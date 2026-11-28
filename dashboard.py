"""ADAPT Command Center: single-page dashboard served by server.py (no build step, works offline).

The hero is a live "swarm vortex": every particle burst is a real record entering the pipeline, the ten orbiting
nodes are the Tri-Cluster agents (they pulse when they act), and the right-hand execution gate is where a human
approves, defers or rejects what the swarm decided ("you approve, it executes").
"""

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ADAPT Command Center</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Barlow+Condensed:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;700&display=swap">
<style>
/* Fonts fall back to system faces offline. */
:root{color-scheme:dark;--bg:#03050C;--panel:rgba(9,14,30,.78);--panel2:#0C1430;--line:#16223F;--line2:#22325A;--text:#E8EEFF;--mute:#6E7EA8;
--blue:#3D7BFF;--blueh:#8DB4FF;--cyan:#5FD4FF;--vio:#A78BFA;--ok:#3DDC97;--warn:#FFB547;--bad:#FF4D6D;--orange:#FF8A3D;
--disp:"Barlow Condensed","Arial Narrow",system-ui,sans-serif;--sans:Inter,system-ui,Segoe UI,sans-serif;--mono:"JetBrains Mono",ui-monospace,Consolas,monospace}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--text);font:13px/1.45 var(--sans)}
button,select,input{font:inherit;color:var(--text)}
.mono{font-family:var(--mono)}.mute{color:var(--mute)}.threat{color:var(--bad)}
.eyebrow{font:500 10px var(--mono);letter-spacing:1.6px;text-transform:uppercase;color:var(--mute)}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
/* ---- top bar ---- */
.topbar{display:flex;flex-wrap:wrap;align-items:center;gap:6px 18px;padding:8px 16px;border-bottom:1px solid var(--line);background:#050915}
.live{display:inline-flex;align-items:center;gap:7px;padding:4px 10px;border:1px solid var(--line2);border-radius:4px;font:600 10px var(--mono);letter-spacing:1.2px}
.live i{width:7px;height:7px;border-radius:50%;background:var(--blue);box-shadow:0 0 8px var(--blue);animation:blink 1.6s infinite}
.live.off i{background:var(--mute);box-shadow:none;animation:none}
@keyframes blink{50%{opacity:.35}}
.stat{display:flex;flex-direction:column;line-height:1.1}.stat b{font:600 15px var(--mono);letter-spacing:.3px}
.spacer{flex:1}
.tb-btn{background:transparent;border:1px solid var(--line2);border-radius:4px;padding:5px 10px;font:600 10px var(--mono);letter-spacing:1.2px;text-transform:uppercase;cursor:pointer}
.tb-btn:hover,.tb-btn:focus-visible{border-color:var(--blue);outline:none}
.tb-btn.on{background:var(--blue);border-color:var(--blue)}
.clock b{font:600 18px var(--mono)}
/* ---- hero ---- */
.hero{display:grid;grid-template-columns:minmax(0,1fr) 380px;border-bottom:1px solid var(--line)}
.stage{position:relative;height:min(74vh,720px);min-height:520px;overflow:hidden;background:radial-gradient(ellipse at 50% 55%,#0a1a4a 0%,#050a1c 45%,#03050c 80%)}
#vortex{position:absolute;inset:0;width:100%;height:100%;display:block;cursor:crosshair}
.ov{position:absolute;pointer-events:none}.ov *{pointer-events:auto}
.title{left:22px;top:18px}
.title h1{margin:4px 0 2px;font:700 46px/0.95 var(--disp);letter-spacing:.5px}.title h1 span{color:var(--blue)}
.title p{margin:0;font-size:13px;color:#C9D4F5}.title .sub{margin-top:4px}
.readouts{right:18px;top:18px;display:flex;gap:6px}
.ro{background:rgba(5,10,26,.7);border:1px solid var(--line2);padding:6px 10px;min-width:84px}
.ro b{display:block;font:600 22px var(--mono)}.ro b small{font-size:11px;color:var(--mute)}
.evcard{right:18px;top:96px;width:280px;background:rgba(6,12,32,.86);border:1px solid var(--line2);border-left:2px solid var(--blue);padding:9px 11px;font-size:12px;transition:opacity .3s}
.evcard .h{display:flex;gap:8px;font:600 10px var(--mono);letter-spacing:1px;color:var(--blueh)}
.agentcard{right:18px;bottom:64px;width:270px;background:rgba(6,12,32,.94);border:1px solid var(--line2);padding:12px;display:none}
.agentcard .h{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.agentcard .glyph{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;font:700 13px var(--disp);border:1px solid}
.agentcard dl{display:grid;grid-template-columns:auto 1fr;gap:3px 10px;margin:0;font:11px var(--mono)}.agentcard dt{color:var(--mute)}.agentcard dd{margin:0;text-align:right}
.stagectl{left:18px;bottom:16px;display:flex;flex-direction:column;gap:6px}
.stagectl .row{display:flex;gap:6px}
.phases{left:50%;bottom:16px;transform:translateX(-50%);display:flex;gap:2px}
.phase{padding:5px 18px 4px;font:600 10px var(--mono);letter-spacing:1.6px;color:var(--mute);border-bottom:2px solid transparent}
.phase.on{color:var(--text);border-bottom-color:var(--blue)}
/* ---- right panel ---- */
.side{background:#050915;border-left:1px solid var(--line);padding:14px 16px;display:flex;flex-direction:column;gap:12px;max-height:max(min(74vh,720px),520px);overflow:auto}
.big{font:700 52px/1 var(--disp);letter-spacing:.5px}.big span{color:var(--blue)}
#spark{width:100%;height:46px;display:block}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;border-top:1px solid var(--line);padding-top:10px}
.grid2 b{display:block;font:600 22px var(--mono);color:var(--blueh)}
.gatehead{display:flex;align-items:center;justify-content:space-between;border-top:1px solid var(--line);padding-top:10px}
.gatehead .cnt{color:var(--orange)}
.gate-title{font:700 22px var(--disp);letter-spacing:.3px;margin:2px 0}.gate-title span{color:var(--blue)}
.routing{font:11px var(--mono);color:var(--mute);border-left:2px solid var(--blue);padding-left:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.gcard{border:1px solid var(--line2);border-left:2px solid var(--orange);padding:9px 10px;background:rgba(12,20,48,.55)}
.gcard.done{border-left-color:var(--line2);opacity:.75}
.gcard .t{display:flex;justify-content:space-between;align-items:center;font:700 13px var(--disp);letter-spacing:.6px}
.tag{font:600 9px var(--mono);letter-spacing:1px;padding:2px 6px;border:1px solid var(--orange);color:var(--orange)}
.tag.ok{border-color:var(--line2);color:var(--mute)}
.gcard .m{font:10px var(--mono);color:var(--mute);margin:3px 0 7px}
.gcard .acts{display:flex;gap:6px}
.gbtn{flex:1;padding:5px 0;font:600 10px var(--mono);letter-spacing:1px;border:1px solid var(--line2);background:transparent;cursor:pointer}
.gbtn.ap{background:var(--blue);border-color:var(--blue)}
.gbtn:hover:not(:disabled),.gbtn:focus-visible{border-color:var(--blueh);outline:none}.gbtn:disabled{opacity:.4;cursor:not-allowed}
.note{font:10px var(--mono);color:var(--mute)}.note b{color:var(--orange);font-weight:600}
select.mini{background:transparent;border:1px solid var(--line2);font:600 10px var(--mono);letter-spacing:1px;padding:3px 4px}
/* ---- timeline + ticker ---- */
.timeline{position:relative;height:96px;border-bottom:1px solid var(--line);background:#040812}
#tl{width:100%;height:100%;display:block}
.rate{position:absolute;right:16px;top:30px;text-align:right}.rate b{display:block;font:700 26px var(--mono)}
.ticker{display:flex;align-items:center;border-bottom:1px solid var(--line);background:#050915;font:600 10px var(--mono);letter-spacing:1.6px;overflow:hidden;white-space:nowrap}
.ticker .run{flex:1;overflow:hidden}.ticker .run span{display:inline-block;padding-left:100%;animation:tick 40s linear infinite}
.ticker em{font-style:normal;color:var(--blue)}
.ticker .badge{padding:8px 14px;border-left:1px solid var(--line);color:var(--orange)}
@keyframes tick{to{transform:translateX(-100%)}}
@media (prefers-reduced-motion:reduce){.ticker .run span{animation:none;padding-left:0}.live i{animation:none}}
/* ---- operations (existing features) ---- */
main{padding:18px 16px 28px;display:grid;gap:16px}
h2{display:flex;align-items:center;gap:8px;margin:0 0 12px;font:600 15px var(--disp);letter-spacing:1.4px;text-transform:uppercase;color:#C9D4F5}
h2::before{content:"";width:6px;height:6px;background:var(--blue)}
h3{margin:0 0 8px;font:500 10px var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--mute)}
.card{background:var(--panel);border:1px solid var(--line);padding:16px;min-width:0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile{background:var(--panel);border:1px solid var(--line);padding:12px 14px}.tile::before{content:"";display:block;width:26px;height:2px;background:var(--a,var(--blue));margin-bottom:8px}
.tile .k{color:var(--mute);font-size:11px}.tile .v{font:600 24px var(--mono);margin-top:2px}
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,520px);gap:16px}.three{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
button.b{background:var(--panel2);border:1px solid var(--line2);padding:7px 12px;font-weight:500;cursor:pointer}
button.b:hover,button.b:focus-visible{border-color:var(--blue);outline:none}button.b:disabled{opacity:.5;cursor:wait}
button.atk{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 55%,transparent);background:color-mix(in srgb,var(--bad) 10%,transparent)}
button.go{background:var(--blue);border-color:var(--blue)}
button.heal{color:var(--vio);border-color:color-mix(in srgb,var(--vio) 55%,transparent);background:color-mix(in srgb,var(--vio) 10%,transparent)}
label{color:var(--mute);font-size:12px;display:inline-flex;gap:10px;align-items:center}label span{font:500 12px var(--mono);color:var(--text)}
select.full{width:100%;background:var(--panel2);border:1px solid var(--line2);padding:8px 10px}
input[type=range]{accent-color:var(--blue);width:180px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mute);font:500 10px var(--mono);letter-spacing:1px;text-transform:uppercase}td{font-family:var(--mono);font-size:11.5px}td:first-child{font-family:var(--sans)}
tbody tr{cursor:pointer}tbody tr:hover,tbody tr:focus{background:var(--panel2);outline:none}
.scroll{max-height:340px;overflow:auto}
pre{margin:0;background:#02040A;border:1px solid var(--line);padding:12px;font:11.5px/1.5 var(--mono);overflow:auto;max-height:340px;white-space:pre-wrap;word-break:break-word}
.pill{display:inline-flex;align-items:center;gap:6px;padding:2px 8px;font:500 10.5px var(--mono);--c:var(--mute);color:var(--c);background:color-mix(in srgb,var(--c) 13%,transparent);border:1px solid color-mix(in srgb,var(--c) 40%,transparent)}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--c)}
.SECURE,.CANONICAL,.REPLAYED,.SAFE,.MANUALLY_RESOLVED{--c:var(--ok)}.TAMPERED,.BLOCKED_ADVERSARIAL,.MALICIOUS,.REJECTED{--c:var(--bad)}
.QUARANTINED,.PENDING_HUMAN_REVIEW,.DUPLICATE{--c:var(--warn)}.idle{--c:var(--mute)}.liveP{--c:var(--blueh)}
dialog{background:#070C1E;color:var(--text);border:1px solid var(--line2);padding:24px;width:min(420px,calc(100vw - 32px))}
dialog::backdrop{background:rgba(3,5,12,.88);backdrop-filter:blur(4px)}code{font-family:var(--mono);color:var(--blueh)}
#toast{position:fixed;right:16px;bottom:16px;max-width:440px;background:#0A1230;border:1px solid var(--blue);padding:12px 14px;display:none;white-space:pre-wrap;font:12px var(--mono);z-index:9}
@media(max-width:1100px){.hero{grid-template-columns:minmax(0,1fr)}.side{border-left:0;border-top:1px solid var(--line);max-height:none}.two,.three{grid-template-columns:minmax(0,1fr)}
  .stage{height:62vh;min-height:440px}.title h1{font-size:36px}.readouts{top:auto;bottom:64px;right:12px}.evcard{display:none}.phases{display:none}}
@media(max-width:640px){.topbar .stat.opt{display:none}.title .sub,.stagectl .eyebrow{display:none}.readouts{display:none}.title{left:14px;top:12px}main{padding:14px 12px}}
</style></head><body>
<div class="topbar" role="banner">
  <span class="live" id="liveBadge"><i></i><span id="liveText">CONNECTING</span></span>
  <div class="stat"><span class="eyebrow">Uptime</span><b id="tbUptime">—</b></div>
  <div class="stat"><span class="eyebrow">Loop</span><b id="tbLoop">0</b></div>
  <div class="stat"><span class="eyebrow">Agents online</span><b id="tbAgents">— / 10</b></div>
  <div class="stat opt"><span class="eyebrow">Records</span><b id="tbRecords">0</b></div>
  <div class="stat opt"><span class="eyebrow">Merkle vault</span><b id="vault" class="mono">—</b></div>
  <div class="spacer"></div>
  <button class="tb-btn" id="verify" title="Re-verify the SHA-256 hash chain over every vaulted record">Signal vault</button>
  <button class="tb-btn" id="pauseStream" title="Stop the running stream">Pause</button>
  <span class="pill idle" id="who">signed out</span><button class="tb-btn" id="logout">Sign out</button>
  <div class="stat clock"><span class="eyebrow">Session</span><b id="clock">--:--:--</b></div>
</div>
<dialog id="login" aria-labelledby="loginTitle">
  <form id="loginForm" method="dialog">
    <h2 id="loginTitle">Sign in to ADAPT</h2>
    <p class="mute" style="margin:-4px 0 14px;font-size:12px">Adversarial Defense &amp; Adaptive Pipeline Telemetry</p>
    <label for="keyInput" style="display:block;margin-bottom:8px">API key</label>
    <input id="keyInput" type="password" autocomplete="off" required placeholder="srdp_…" style="width:100%;background:var(--panel2);border:1px solid var(--line2);padding:10px 12px;font-family:var(--mono)">
    <p class="mute" style="font-size:12px">Kept for this browser tab only. Ask an admin for a key (<code>python server.py create-key NAME ROLE</code>).</p>
    <p id="loginErr" class="threat" role="alert" style="min-height:1em;font-size:12px"></p>
    <button class="b go" type="submit">Sign in</button>
  </form>
</dialog>

<section class="hero" aria-label="Swarm command view">
  <div class="stage">
    <canvas id="vortex" aria-label="Live swarm vortex: records stream into the core; three cluster leads orbit it, each with three worker satellites"></canvas>
    <div class="ov title">
      <div class="eyebrow">— The engine · live</div>
      <h1>THE <span>SWARM</span></h1>
      <p>Three clusters. Ten workers. One shared intelligence.</p>
      <div class="eyebrow sub" id="fieldLine">— records · 3 clusters · 10 workers · 0 signals/s</div>
    </div>
    <div class="ov readouts">
      <div class="ro" title="Average semantic confidence of the swarm's recent decisions"><div class="eyebrow">Conviction</div><b id="roConv">—</b></div>
      <div class="ro" title="Share of recent records the shared registry resolved on the Tier-1 fast path"><div class="eyebrow">Coherence</div><b id="roCoh">—<small>%</small></b></div>
      <div class="ro" title="Share of vaulted records whose SHA-256 chain link verifies"><div class="eyebrow">Integrity</div><b id="roInt">—<small>%</small></b></div>
    </div>
    <div class="ov evcard" id="evcard" aria-live="polite"><div class="h"><span id="evAgent">—</span><span id="evKind" class="mute"></span><span class="spacer"></span><span id="evTime" class="mute"></span></div><div id="evText" style="margin-top:4px">Waiting for the swarm…</div></div>
    <div class="ov agentcard" id="agentcard" role="dialog" aria-label="Agent detail">
      <div class="h"><div class="glyph" id="acGlyph"></div><div><b id="acName" style="font:700 15px var(--disp);letter-spacing:.6px"></b><div class="eyebrow" id="acRole"></div></div><span class="spacer" style="flex:1"></span><button class="tb-btn" id="acClose" aria-label="Close agent detail">✕</button></div>
      <dl><dt>Cluster</dt><dd id="acCluster"></dd><dt>State</dt><dd id="acState"></dd><dt>Invocations</dt><dd id="acInv"></dd><dt>Last event</dt><dd id="acLast"></dd><dt>At</dt><dd id="acAt"></dd></dl>
    </div>
    <div class="ov stagectl">
      <div class="row"><button class="tb-btn" id="pauseAnim">Pause</button><button class="tb-btn" id="resetView">Reset view</button></div>
      <div class="eyebrow">Drag rotate · click an agent</div>
      <div class="sr-only" id="agentList" aria-label="Agents"></div>
    </div>
    <div class="ov phases" aria-label="Pipeline stage of the latest decision"><span class="phase" data-p="VAULT">Vault</span><span class="phase" data-p="MAP">Map</span><span class="phase" data-p="GUARD">Guard</span><span class="phase" data-p="COMMIT">Commit</span></div>
  </div>
  <aside class="side" aria-label="Execution gate">
    <div><div class="eyebrow">— Records secured · live</div>
      <div class="big"><span>+</span><span id="bigNum" style="color:var(--text)">0</span></div>
      <div class="eyebrow" id="bigSub">—</div></div>
    <canvas id="spark" aria-hidden="true"></canvas>
    <div class="grid2">
      <div><div class="eyebrow">Signals processed</div><b id="gSignals">0</b><div class="eyebrow" id="gSignalsSub"></div></div>
      <div><div class="eyebrow">Threats blocked</div><b id="gThreats">0</b><div class="eyebrow">zero trust</div></div>
      <div><div class="eyebrow">Decisions routed</div><b id="gDecisions">0</b><div class="eyebrow">this session</div></div>
      <div><div class="eyebrow">Actions executed</div><b id="gActions">0</b><div class="eyebrow" id="gActionsSub">human-gated 0</div></div>
    </div>
    <div class="gatehead"><span class="eyebrow">— Execution gate · <span class="cnt" id="gateCount">0 awaiting you</span></span>
      <label class="sr-only" for="gateMode">Autonomy mode</label><select class="mini" id="gateMode" title="GATED: every patch waits for a human. AUTO: conviction-grade patches execute themselves."><option value="gated">GATED</option><option value="auto">AUTO</option></select></div>
    <div class="gate-title">YOU APPROVE. <span>IT EXECUTES.</span></div>
    <div class="routing" id="routing">Now routing · —</div>
    <div id="gateList" style="display:flex;flex-direction:column;gap:8px"></div>
    <div class="note"><b>Human review</b> gates every consequential action. Attacks are blocked automatically.</div>
  </aside>
</section>
<div class="timeline" aria-label="Activity timeline: ingest rate with swarm decisions"><canvas id="tl"></canvas><div class="rate"><b id="rateNow">0</b><span class="eyebrow">rec / s</span></div></div>
<div class="ticker" aria-hidden="true"><div class="run"><span>THREE CLUSTERS. TEN WORKERS. ONE LOOP. <em>RUNNING 24/7.</em> &nbsp;·&nbsp; IT'S NOT A WORKLOAD PROBLEM. IT'S A <em>SCHEMA</em> PROBLEM. &nbsp;·&nbsp; ZERO TRUST. <em>ALWAYS.</em> &nbsp;·&nbsp; EVERY RECORD HASHED BEFORE IT IS READ. &nbsp;·&nbsp; THE SWARM DECIDES. <em>YOU EXECUTE.</em> &nbsp;·&nbsp;</span></div><div class="badge" id="dataBadge">—</div></div>

<main>
  <section class="tiles" aria-label="Live metrics">
    <div class="tile" style="--a:var(--blue)"><div class="k">Total ingested</div><div class="v" id="m_total_ingested">0</div></div>
    <div class="tile" style="--a:var(--ok)"><div class="k">Canonical events</div><div class="v" id="m_canonical_events">0</div></div>
    <div class="tile" style="--a:var(--vio)"><div class="k">Auto-healed drifts</div><div class="v" id="m_auto_healed_drifts">0</div></div>
    <div class="tile" style="--a:var(--bad)"><div class="k">Attacks blocked</div><div class="v" id="m_attacks_blocked">0</div></div>
    <div class="tile" style="--a:var(--warn)"><div class="k">DLQ open (quarantined · human review)</div><div class="v" id="m_dlq_quarantined">0</div></div>
    <div class="tile" style="--a:var(--cyan)"><div class="k">Avg latency (ms)</div><div class="v" id="m_avg_latency_ms">0</div></div>
    <div class="tile" style="--a:var(--vio)"><div class="k">Learned synonyms</div><div class="v" id="m_learned_synonyms">0</div></div>
    <div class="tile" style="--a:var(--orange)"><div class="k">Malware-infra hits · indicators</div><div class="v" id="m_intel">0</div></div>
  </section>
  <section class="two">
    <div class="card"><h2>Purple-team console</h2>
      <div class="row">
        <button class="b" data-kind="clean">Clean event</button>
        <button class="b" data-kind="benign_drift">Benign drift</button>
        <button class="b" data-kind="zeek_shift">Zeek cryptic shift</button>
        <button class="b" data-kind="zeek_native">Native Zeek conn.log</button>
        <button class="b atk" data-kind="mass_assignment">Mass-assignment attack</button>
        <button class="b atk" data-kind="prompt_injection">Prompt injection</button>
        <button class="b atk" data-kind="sqli_xss">SQLi / XSS</button>
      </div>
      <h3 style="margin-top:16px">Live stream</h3>
      <div class="row">
        <label style="display:flex;width:100%"><span class="sr-only">Mode</span><select class="full" id="mode"><option value="dataset">Offline dataset replay (synthetic Zeek/Suricata/CIC-IDS/UNSW)</option>
          <option value="cic-ids2017">Real CIC-IDS2017 CSV replay</option>
          <option value="unsw-nb15">Real UNSW-NB15 CSV replay</option>
          <option value="ton-iot">Real TON_IoT network CSV replay</option>
          <option value="cse-cic-ids2018">Real CSE-CIC-IDS2018 CSV replay (no IPs: quarantine test)</option>
          <option value="live-urlhaus">Live abuse.ch URLhaus feed</option><option value="live-wikimedia">Live Wikimedia EventStreams</option>
          <option value="live-feodo">Live abuse.ch Feodo botnet C2 feed</option>
          <option value="live-threatfox">Live abuse.ch ThreatFox IOCs (needs key)</option>
          <option value="live-urlhaus-api">Live URLhaus API, just reported (needs key)</option></select></label>
        <label>Rate <input id="rate" type="range" min="1" max="50" value="5"> <span id="rateV">5</span>/s</label>
        <label>Chaos <input id="chaos" type="range" min="0" max="100" value="20"> <span id="chaosV">20</span>%</label>
        <button class="b go" id="start">Start</button><button class="b" id="stop">Stop</button>
      </div>
      <p class="mute" id="streamInfo" style="margin:8px 0 0"></p>
      <p class="mute" id="rcvInfo" style="margin:4px 0 0;font-size:12px"></p>
      <div class="row" style="margin-top:12px"><button class="b heal" id="heal">Run agentic healer &amp; replay DLQ</button></div>
    </div>
    <div class="card"><h2>Dead-letter queue</h2><div class="scroll"><table>
      <thead><tr><th>Status</th><th>Reason</th><th>Verdict</th><th></th></tr></thead><tbody id="dlq"></tbody></table></div></div>
  </section>
  <section class="card"><h2>Transformation ledger · live</h2><div class="scroll"><table>
    <thead><tr><th>Source</th><th>Outcome</th><th>Tier</th><th>Conf</th><th>ms</th><th>Threats / stripped</th></tr></thead>
    <tbody id="ledger"></tbody></table></div></section>
  <section class="card"><h2>Record inspector <span class="mute" id="insId" style="text-transform:none;font:11px var(--mono)"></span></h2>
    <div class="three">
      <div><h3>Raw ingested payload · vault</h3><pre id="insRaw">Select a ledger or DLQ row, a gate card, or an event.</pre></div>
      <div><h3>Applied transformation lineage</h3><pre id="insLin"></pre></div>
      <div><h3>Normalized canonical row</h3><pre id="insCan"></pre></div>
    </div></section>
  <section class="card"><h2>Threat intelligence · malware infrastructure</h2>
    <div class="row" style="margin-bottom:10px"><button class="b" id="intelRefresh" title="Admin only: downloads Feodo botnet C2 IPs and URLhaus malware hosts">Refresh malware intel</button>
      <span class="mute" id="intelInfo" style="font-size:12px"></span></div>
    <div class="scroll"><table><thead><tr><th>Record</th><th>Indicator</th><th>Field</th><th>Malware</th><th>Feed</th><th>Seen via</th><th>When</th></tr></thead>
      <tbody id="intelHits"></tbody></table></div>
    <p class="mute" style="font-size:12px;margin:8px 0 0">Records touching a known botnet C2 or malware host are kept (they are the evidence), flagged here and sent to SOAR so a firewall or EDR can block the indicator. Shared platforms such as GitHub or Google Drive are never treated as indicators.</p></section>
  <section class="card"><h2>Perimeter shields · live defence telemetry</h2>
    <div class="scroll"><table><thead><tr><th>Shield</th><th>Count</th><th>What it stopped</th></tr></thead>
      <tbody id="shields"></tbody></table></div>
    <p class="mute" style="font-size:12px;margin:8px 0 0">From <code>/api/v1/security/telemetry</code>. ML flow flags mark a record for analysts; they never block it on their own.</p></section>
  <section class="card"><h2>Reports &amp; exports</h2>
    <div class="row"><button class="b" data-dl="/api/v1/reports/summary?format=md" data-name="adapt-report.md">Operations report (.md)</button>
      <button class="b" data-dl="/api/v1/export/canonical.csv" data-name="adapt-canonical.csv">Canonical events (.csv)</button>
      <button class="b" data-dl="/api/v1/export/ledger.csv" data-name="adapt-ledger.csv">Transformation ledger (.csv)</button>
      <button class="b" data-dl="/api/v1/export/dlq.csv" data-name="adapt-dlq.csv">Dead-letter queue (.csv)</button>
      <button class="b" data-dl="/api/v1/export/intel_hits.csv" data-name="adapt-intel-hits.csv">Malware-infra hits (.csv)</button></div>
    <p class="mute" style="font-size:12px;margin:8px 0 0">Latest 10,000 rows per export. Raw vault payloads are never exported. Every export is recorded in the audit log.</p></section>
  <section class="card"><h2>Learned synonym registry</h2><div class="scroll"><table>
    <thead><tr><th>Alias</th><th>Canonical</th><th>Origin</th><th>Confidence</th></tr></thead><tbody id="reg"></tbody></table></div></section>
</main>
<div id="toast" role="status" aria-live="polite"></div>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=n=>Number(n||0).toLocaleString('en-US');
const hhmmss=ts=>new Date(ts*1000).toTimeString().slice(0,8);
const setHTML=(el,html)=>{if(el.__h!==html){el.__h=html;el.innerHTML=html}};  // keep focus: only touch the DOM on change
const store={get:()=>{try{return sessionStorage.getItem('srdpKey')||''}catch(e){return window.__k||''}},set:v=>{window.__k=v;try{v?sessionStorage.setItem('srdpKey',v):sessionStorage.removeItem('srdpKey')}catch(e){}}};
const api=async(path,opt={})=>{const r=await fetch(path,{...opt,headers:{'Content-Type':'application/json','X-API-Key':store.get()}});const j=await r.json();
  if(r.status===401){store.set('');showLogin('This key is not valid any more. If the database was reset, sign in with the new key from admin_key.txt.');throw new Error('not signed in')}
  if(!r.ok)throw new Error(j.detail?(typeof j.detail==='string'?j.detail:JSON.stringify(j.detail)):r.status);return j};
const post=(p,b)=>api(p,{method:'POST',body:JSON.stringify(b||{})});
let toastT;function toast(t){const el=$('toast');el.textContent=t;el.style.display='block';clearTimeout(toastT);toastT=setTimeout(()=>el.style.display='none',6000)}
let timers=[];
// a dropped server must be visible, not a frozen dashboard showing stale numbers
function netFail(e){if(e.message==='not signed in')return;$('vault').textContent='SERVER UNREACHABLE';$('vault').style.color='var(--bad)';$('liveText').textContent='OFFLINE';$('liveBadge').classList.add('off')}
function showLogin(msg=''){timers.forEach(clearInterval);timers=[];$('loginErr').textContent=msg;$('who').textContent='signed out';$('who').className='pill idle';if(!$('login').open)$('login').showModal();$('keyInput').focus()}
async function signIn(key){store.set(key);try{const me=await api('/api/v1/whoami');S.me=me;$('who').textContent=`${me.name} · ${me.role}`;$('who').className='pill liveP';$('login').close();
  $('gateMode').disabled=me.role!=='admin';refresh();refreshSlow();timers=[setInterval(refresh,1000),setInterval(refreshSlow,5000)]}catch(e){store.set('');if(e.message!=='not signed in')showLogin(e.message);else $('loginErr').textContent='Invalid API key.'}}

/* ================= state ================= */
const CLUSTER={semantic:'#5FD4FF',security:'#FF3B5C',remediation:'#2EE6A0'};
const FLARE={ok:'#3DDC97',bad:'#FF3B5C'};
const OUTC={CANONICAL:[141,180,255],QUARANTINED:[255,181,71],DUPLICATE:[110,126,168],REPLAYED:[61,220,151],THREAT:[255,77,109]};
const S={me:null,agents:[],events:[],mode:'auto',pulses:[],nodes:[],vaultTs:null,lastEvTs:null,secFlare:null,sel:null,anim:true,rot:0,drag:null,sparks:[],lastLedger:0,rate:[],lastTotal:null,lastT:null,
         metrics:null,phase:'VAULT',integrity:null,stream:{}};

/* ================= vortex ================= */
const cv=$('vortex'),cx=cv.getContext('2d');let W=0,H=0,DPR=1;
const REDUCED=matchMedia('(prefers-reduced-motion: reduce)').matches;
// filaments: twisted glowing threads forming the spindle; hot-spots travel along them; dust adds depth
const NF=REDUCED?40:150,F=[];for(let i=0;i<NF;i++)F.push({ph:Math.random()*Math.PI*2,tw:1.2+Math.random()*3.2,sp:(.15+Math.random()*.35)*(Math.random()<.5?-1:1),
  wd:.25+Math.random()*.85,br:Math.random()<.12,wob:Math.random()*6});
const HOT=[];for(let i=0;i<(REDUCED?4:14);i++)HOT.push({f:Math.random()*NF|0,u:Math.random()*2-1,v:(.08+Math.random()*.25)*(Math.random()<.5?-1:1),s:.6+Math.random()*1.4});
const DUST=[];for(let i=0;i<(REDUCED?60:260);i++)DUST.push({y:Math.random()*2-1,a:Math.random()*Math.PI*2,r:Math.random(),s:.3+Math.random()});
function resize(){DPR=Math.min(2,devicePixelRatio||1);const r=cv.getBoundingClientRect();W=r.width;H=r.height;cv.width=W*DPR;cv.height=H*DPR;cx.setTransform(DPR,0,0,DPR,0,0);cx.fillStyle='#03050c';cx.fillRect(0,0,W,H)}
addEventListener('resize',resize);
const NARROW=()=>W<640;
const ORB=()=>NARROW()?{cx:W*.5,cy:H*.62,rx:W*.3,ry:H*.17}:{cx:W*.47,cy:H*.56,rx:Math.min(W*.34,470),ry:Math.min(H*.22,185)};
// Tri-cluster hierarchy. ARBITER (3A consensus) and HERALD (3D SOAR) act through the remediation lead itself;
// MERKLE-LOGGER is the vault's hash-chain write, which happens on every ingest before any agent runs.
const TREE=[
  {id:'L1',key:'semantic',name:'SEMANTIC ARCHITECT',sats:[['1A','LEXICAL'],['1B','VALUE-PROFILER'],['1C','UNROLLER']],own:[]},
  {id:'L2',key:'security',name:'SECURITY AUDITOR',sats:[['2A','MASS-ASSIGN'],['2B','INJECTION-SCAN'],['2C','PII-GUARD'],['2D','PROMPT-FIREWALL']],own:[]},
  {id:'L3',key:'remediation',name:'REMEDIATION ORCHESTRATOR',sats:[['3B','REGISTRY-PATCH'],['3C','DLQ-REPLAY'],['VAULT','MERKLE-LOGGER']],own:['3A','3D']}];
const ACTIVE_S=4;
function agentById(id){if(id==='VAULT')return{id:'VAULT',callsign:'MERKLE-LOGGER',cluster:'remediation',state:S.vaultTs&&Date.now()/1000-S.vaultTs<ACTIVE_S?'ACTIVE':'IDLE',
    role:'SHA-256 hash-chain vault writer (every ingest, before any agent)',invocations:S.metrics?S.metrics.total_ingested:0,
    last_event:S.vaultTs?'chained the latest record':null,last_ts:S.vaultTs||null};
  return S.agents.find(a=>a.id===id)}
const isActive=a=>!!(a&&a.last_ts&&Date.now()/1000-a.last_ts<ACTIVE_S);
function layout(t){const o=ORB(),N=[],nar=NARROW();
  TREE.forEach((L,i)=>{const a=i/3*Math.PI*2+t*.03+S.rot-Math.PI/2,lx=o.cx+Math.cos(a)*o.rx,ly=o.cy+Math.sin(a)*o.ry,lz=Math.sin(a),d=(lz+1)/2;
    const sr=(nar?24:62)*(.75+.35*d),dir=i%2?-1:1,kids=[];
    const lead={id:L.id,lead:true,key:L.key,label:L.name,x:lx,y:ly,z:lz,d,r:(nar?13:21)+d*(nar?6:12),sr,kids};
    L.sats.forEach(([id,label],j)=>{const b=j/L.sats.length*Math.PI*2+t*.45*dir,sz=lz+Math.sin(b)*.25;
      kids.push({id,label,key:L.key,parent:lead,x:lx+Math.cos(b)*sr,y:ly+Math.sin(b)*sr*.42,z:sz,d:Math.max(0,Math.min(1,(sz+1)/2)),r:(nar?5:8)+d*(nar?3:5)})});
    lead.active=kids.some(k=>isActive(agentById(k.id)))||L.own.some(id=>isActive(agentById(id)));N.push(lead,...kids)});
  N.forEach(n=>{if(!n.lead)n.active=isActive(agentById(n.id))});return N}
function nodeRadius(n){return n.r}
const env=y=>Math.pow(Math.max(0,1-y*y),.75);
function filPoint(f,y,t,cxm,cym,R,HH){const a=f.ph+f.tw*y+t*f.sp+S.rot,r=R*env(y)*f.wd*(1+.12*Math.sin(3*y+t*.7+f.wob));
  return[cxm+Math.cos(a)*r,cym+y*HH+Math.sin(a)*r*.18,Math.sin(a)]}
function glow(x,y,r,rgb,a){const g=cx.createRadialGradient(x,y,0,x,y,r);g.addColorStop(0,`rgba(${rgb},${a})`);g.addColorStop(1,`rgba(${rgb},0)`);cx.fillStyle=g;cx.fillRect(x-r,y-r,r*2,r*2)}
function hex2rgb(h){const n=parseInt(h.slice(1),16);return`${n>>16&255},${n>>8&255},${n&255}`}
function glyph(kind,x,y,s,col){cx.strokeStyle=col;cx.lineWidth=1.4;cx.beginPath();
  if(kind==='semantic'){cx.arc(x,y,s*.35,0,7);cx.moveTo(x+s*.7,y);cx.arc(x,y,s*.7,0,7)}
  else if(kind==='security'){cx.moveTo(x,y-s*.8);cx.lineTo(x+s*.65,y-s*.45);cx.lineTo(x+s*.55,y+s*.25);cx.lineTo(x,y+s*.8);cx.lineTo(x-s*.55,y+s*.25);cx.lineTo(x-s*.65,y-s*.45);cx.closePath()}
  else{for(let k=0;k<6;k++){const a=Math.PI/6+k*Math.PI/3;k?cx.lineTo(x+Math.cos(a)*s*.75,y+Math.sin(a)*s*.75):cx.moveTo(x+Math.cos(a)*s*.75,y+Math.sin(a)*s*.75)}cx.closePath();cx.moveTo(x+s*.18,y);cx.arc(x,y,s*.18,0,7)}
  cx.stroke()}
function drawOrb(n,t){const col=n.key==='security'&&n.active&&!n.lead&&S.secFlare&&Date.now()/1000-S.secFlare.ts<ACTIVE_S?S.secFlare.col:CLUSTER[n.key],
    rgb=hex2rgb(col),r=n.r,d=n.d,sel=S.sel===n.id,nar=NARROW();
  cx.globalCompositeOperation='lighter';glow(n.x,n.y,r*(n.active?(n.lead?2.8:3.2):(n.lead?2:1.6)),rgb,(n.active?.36:.13)*(.5+.5*d));
  cx.globalCompositeOperation='source-over';cx.globalAlpha=.55+.45*d;
  const g=cx.createRadialGradient(n.x-r*.3,n.y-r*.3,r*.1,n.x,n.y,r);g.addColorStop(0,`rgba(${rgb},${n.lead?.42:.55})`);g.addColorStop(1,'rgba(5,10,26,.95)');
  cx.fillStyle=g;cx.beginPath();cx.arc(n.x,n.y,r,0,7);cx.fill();
  cx.strokeStyle=col;cx.lineWidth=sel?2.6:(n.lead?1.5:1.1);cx.beginPath();cx.arc(n.x,n.y,r,0,7);cx.stroke();
  if(n.lead){cx.globalAlpha=(.3+.3*d)*(n.active||sel?1.7:1);cx.lineWidth=1;cx.beginPath();cx.arc(n.x,n.y,r+5,0,7);cx.stroke();glyph(n.key,n.x,n.y,r*.6,col)}
  if(n.active){const pr=r+4+((t*(n.lead?26:34))%(n.lead?18:10));cx.globalAlpha=Math.max(0,1-(pr-r)/(n.lead?23:13));cx.lineWidth=1;cx.beginPath();cx.arc(n.x,n.y,pr,0,7);cx.stroke()}
  cx.textAlign='center';cx.textBaseline='middle';cx.globalAlpha=.6+.4*d;
  if(n.lead){const fs=nar?10:Math.round(12+d*3);cx.fillStyle='#E8EEFF';cx.font=`700 ${fs}px "Barlow Condensed",Arial Narrow,sans-serif`;
    cx.fillText(n.label,n.x,n.y+r+n.sr*.42+fs);if(!nar){cx.fillStyle=n.active?col:'#6E7EA8';cx.font='9px "JetBrains Mono",monospace';cx.fillText((n.active?'ACTIVE · ':'IDLE · ')+n.kids.length+' WORKERS',n.x,n.y+r+n.sr*.42+fs+12)}}
  else if(!nar||sel){cx.fillStyle=n.active?col:'#8B9AC4';cx.font=`${n.active?600:500} ${nar?8:9}px "JetBrains Mono",monospace`;cx.fillText(n.label,n.x,n.y-r-7)}
  cx.globalAlpha=1}
function drawPulses(dt,P0){S.pulses=S.pulses.filter(p=>p.life>0);cx.globalCompositeOperation='lighter';
  for(const p of S.pulses){p.life-=dt/1000;const a=P0[p.from],b=P0[p.to];if(!a||!b)continue;const k=1-Math.max(0,p.life)/p.max,rgb=hex2rgb(p.col);
    for(let q=0;q<4;q++){const kk=Math.max(0,k-q*.05),x=a.x+(b.x-a.x)*kk,y=a.y+(b.y-a.y)*kk;glow(x,y,(q?3:6)*(1-q*.18),rgb,(q?.35:.85)*(1-q*.2))}}
  cx.globalCompositeOperation='source-over'}
function pulse(from,to,col,dur=.9){if(S.pulses.length<80)S.pulses.push({from,to,col,life:dur,max:dur})}
let tPrev=performance.now(),tAcc=0;
// Relay pulse: a comet rides the main orbit lead -> lead in pipeline order (Semantic -> Security -> Remediation -> ...),
// using the same angles as layout() so it lands exactly on each lead; drawn before the nodes so it sinks into them.
const HOP_S=2.4,KEYS=['semantic','security','remediation'];
function orbitRelay(o,t,front){const base=t*.03+S.rot-Math.PI/2,u=Math.max(0,t)/HOP_S,hop=Math.floor(u)%3,f=u%1,TAU=Math.PI*2;
  const e=f<.5?2*f*f:1-2*(1-f)*(1-f),speed=f<.5?4*f:4*(1-f);  // eased position and its derivative (0 at launch/landing, 2 mid-hop)
  const c0=hex2rgb(CLUSTER[KEYS[hop]]).split(',').map(Number),c1=hex2rgb(CLUSTER[KEYS[(hop+1)%3]]).split(',').map(Number),
    rgb=c0.map((v,i)=>Math.round(v+(c1[i]-v)*e)).join(','),a0=base+hop/3*TAU,a1=a0+TAU/3,head=a0+e*TAU/3,
    at=g=>({x:o.cx+Math.cos(g)*o.rx,y:o.cy+Math.sin(g)*o.ry,d:(Math.sin(g)+1)/2}),near=g=>Math.sin(g)>=0;
  cx.globalCompositeOperation='lighter';cx.lineCap='round';
  // tapered streak: longer the faster it moves, thinner and fainter towards the tail and on the far side of the orbit
  const len=Math.min(head-a0,.06+.3*speed/2),N=18;
  for(let k=0;k<N;k++){const g0=head-len*k/N,g1=head-len*(k+1)/N;if(near((g0+g1)/2)!==front)continue;
    const p=at(g0),q=at(g1),fade=1-k/N,sc=.55+.6*p.d;
    cx.strokeStyle=`rgba(${rgb},${(.08+.5*fade*fade)*(.45+.55*p.d)})`;cx.lineWidth=(1+5*fade)*sc;
    cx.beginPath();cx.moveTo(p.x,p.y);cx.lineTo(q.x,q.y);cx.stroke()}
  // sparks shed along the tail drift outward and fade (deterministic per spark, so no state to keep)
  for(let j=0;j<10;j++){const age=(t*1.7+j*.137)%1,g=head-len*(.15+.85*age);if(g<a0||near(g)!==front)continue;
    const p=at(g),r=Math.sin(j*91.7)*.5,out=(6+18*age)*(.55+.6*p.d);
    glow(p.x+Math.cos(g)*out*r,p.y+Math.sin(g)*out*.6+out*.25*r,(1.6+2*(1-age))*(.6+.5*p.d),rgb,.55*(1-age)*speed/2)}
  if(near(head)===front){const p=at(head),sc=.55+.6*p.d,fl=.9+.1*Math.sin(t*37);
    glow(p.x,p.y,22*sc,rgb,.3*(.45+.55*p.d));glow(p.x,p.y,9*sc,rgb,.7*fl);glow(p.x,p.y,3.5*sc,'255,255,255',.95*fl)}
  // launch and landing shockwaves on the leads
  const ring=(g,k)=>{if(near(g)!==front)return;const p=at(g),sc=.55+.6*p.d;
    cx.strokeStyle=`rgba(${rgb},${.55*(1-k)})`;cx.lineWidth=1.5*sc;cx.beginPath();cx.ellipse(p.x,p.y,(14+46*k)*sc,(14+46*k)*sc*.45,0,0,TAU);cx.stroke();
    glow(p.x,p.y,(12+30*k)*sc,rgb,.3*(1-k))};
  if(f<.18)ring(a0,f/.18);if(f>.82)ring(a1,(f-.82)/.18);
  cx.lineCap='butt';cx.globalCompositeOperation='source-over'}
function frame(now){requestAnimationFrame(frame);if(document.hidden||!W)return;const dt=Math.max(0,Math.min(50,now-tPrev));  /* rAF's first timestamp can predate tPrev */tPrev=now;if(!S.anim)return;tAcc+=dt/1000;
  const o=ORB(),t=tAcc,cxm=o.cx,cym=o.cy-H*(NARROW()?.1:.06),R=Math.min(W*(NARROW()?.2:.1),130),HH=H*(NARROW()?.36:.44);
  const spin=1+Math.min(2,(S.rate.at(-1)||0)/15);
  cx.globalCompositeOperation='source-over';cx.fillStyle='rgba(3,6,16,0.5)';cx.fillRect(0,0,W,H);
  cx.globalCompositeOperation='lighter';glow(cxm,cym,R*3.2,'61,123,255',.2);glow(cxm,cym+HH*.1,R*1.4,'141,180,255',.12);
  // primary orbit, then each cluster's sub-orbit trajectory and its lead-worker filaments
  cx.strokeStyle='rgba(141,180,255,0.12)';cx.lineWidth=1;cx.beginPath();cx.ellipse(o.cx,o.cy,o.rx,o.ry,0,0,Math.PI*2);cx.stroke();
  if(!REDUCED)orbitRelay(o,t,false);  // far side: behind the spindle
  const NODES=layout(t);S.nodes=NODES;const P0={core:{x:cxm,y:cym}};NODES.forEach(n=>P0[n.id]=n);
  NODES.filter(n=>n.lead).forEach(L=>{const col=CLUSTER[L.key],rgb=hex2rgb(col);
    cx.strokeStyle=`rgba(${rgb},${.16+.14*L.d})`;cx.lineWidth=1;cx.beginPath();cx.ellipse(L.x,L.y,L.sr,L.sr*.42,0,0,Math.PI*2);cx.stroke();
    cx.setLineDash(L.active?[7,6]:[1,7]);cx.lineDashOffset=L.active?(L.key==='remediation'?t*40:-t*40):0;
    cx.strokeStyle=L.active?`rgba(${rgb},.8)`:'rgba(141,180,255,0.16)';cx.lineWidth=L.active?1.5:1;cx.beginPath();cx.moveTo(cxm,cym);cx.lineTo(L.x,L.y);cx.stroke();cx.setLineDash([]);
    L.kids.forEach(k=>{const mx=(L.x+k.x)/2+(k.y-L.y)*.25,my=(L.y+k.y)/2-(k.x-L.x)*.25;
      cx.strokeStyle=k.active?`rgba(${rgb},.85)`:`rgba(${rgb},.22)`;cx.lineWidth=k.active?1.3:.8;cx.beginPath();cx.moveTo(L.x,L.y);cx.quadraticCurveTo(mx,my,k.x,k.y);cx.stroke();
      if(k.active){const f=(t*1.8+k.label.length*.13)%1,x=(1-f)*(1-f)*L.x+2*(1-f)*f*mx+f*f*k.x,y=(1-f)*(1-f)*L.y+2*(1-f)*f*my+f*f*k.y;
        cx.globalCompositeOperation='lighter';glow(x,y,4,rgb,.9);cx.globalCompositeOperation='source-over'}})});
  const nowS=Date.now()/1000;
  NODES.filter(n=>n.z<0).sort((p,q)=>p.z-q.z).forEach(n=>drawOrb(n,t));
  cx.globalCompositeOperation='lighter';
  // filaments
  const ts=t*spin;cx.lineWidth=.8;
  for(const f of F){cx.strokeStyle=f.br?'rgba(225,236,255,0.22)':'rgba(96,150,255,0.085)';cx.beginPath();
    for(let k=0;k<=46;k++){const y=-1+2*k/46,[x,yy]=filPoint(f,y,ts,cxm,cym,R,HH);k?cx.lineTo(x,yy):cx.moveTo(x,yy)}cx.stroke()}
  // hot-spots travelling along filaments
  for(const h of HOT){h.u+=h.v*dt/1000*spin;if(h.u>1)h.u=-1;if(h.u<-1)h.u=1;const[x,y,z]=filPoint(F[h.f],h.u,ts,cxm,cym,R,HH);
    glow(x,y,5+3*h.s,'170,205,255',.22+.3*(z+1)/2);glow(x,y,1.6,'255,255,255',.85)}
  // dust
  for(const p of DUST){p.a+=.004*p.s*spin;p.y-=.0012*p.s*spin;if(p.y<-1)p.y=1;const r=R*1.25*env(p.y)*(.3+.7*p.r),z=Math.sin(p.a);
    cx.fillStyle=`rgba(190,215,255,${.15+.35*(z+1)/2})`;cx.fillRect(cxm+Math.cos(p.a)*r,cym+p.y*HH+z*r*.18,1.1,1.1)}
  // record sparks flying into the core
  S.sparks=S.sparks.filter(s=>s.life>0);for(const s of S.sparks){s.life-=dt/1000;const k=1-Math.max(0,s.life)/s.max;
    const x=s.x0+(cxm-s.x0)*Math.pow(k,1.6),y=s.y0+(cym+s.dy-s.y0)*Math.pow(k,1.6),fade=Math.min(1,s.life*2);glow(x,y,6,s.c.join(','),.75*fade);glow(x,y,1.4,'255,255,255',.8*fade)}
  cx.globalCompositeOperation='source-over';
  // front nodes over the core, then event pulses travelling the hierarchy
  if(!REDUCED)orbitRelay(o,t,true);  // near side: in front of the spindle, still under the near orbs
  NODES.filter(n=>n.z>=0).sort((p,q)=>p.z-q.z).forEach(n=>drawOrb(n,t));
  drawPulses(dt,P0);
  cx.textAlign='start';cx.textBaseline='alphabetic'}
function spawn(kind,n=1){if(!W)return;const o=ORB();for(let i=0;i<n&&S.sparks.length<50;i++){const a=Math.random()*Math.PI*2;const life=1.2+Math.random()*.8;
  S.sparks.push({x0:o.cx+Math.cos(a)*W*.45,y0:o.cy+Math.sin(a)*H*.45,dy:(Math.random()-.5)*H*.5,c:OUTC[kind]||OUTC.CANONICAL,life,max:life})}}
cv.addEventListener('pointerdown',e=>{S.drag={x:e.clientX,rot:S.rot,moved:false}});
addEventListener('pointerup',e=>{const d=S.drag;S.drag=null;if(!d||d.moved)return;const r=cv.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;
  const hit=(S.nodes||[]).slice().sort((p,q)=>q.z-p.z).find(n=>Math.hypot(n.x-x,n.y-y)<n.r+6);if(hit)selectAgent(hit.id)});
addEventListener('pointermove',e=>{if(!S.drag)return;const dx=e.clientX-S.drag.x;if(Math.abs(dx)>3)S.drag.moved=true;S.rot=S.drag.rot+dx/240});
$('resetView').onclick=()=>{S.rot=0;selectAgent(null)};
$('pauseAnim').onclick=()=>{S.anim=!S.anim;$('pauseAnim').textContent=S.anim?'Pause':'Resume';$('pauseAnim').classList.toggle('on',!S.anim)};
function cardData(id){const L=TREE.find(x=>x.id===id);
  if(!L){const a=agentById(id);if(!a)return null;const lbl=TREE.flatMap(x=>x.sats).find(s=>s[0]===id);return{...a,title:lbl?lbl[1]:a.callsign,glyph:id==='VAULT'?'#':id,sub:`${a.callsign} · ${a.role}`}}
  const ags=[...L.sats.map(s=>agentById(s[0])),...L.own.map(agentById)].filter(Boolean),last=ags.filter(a=>a.last_ts).sort((p,q)=>q.last_ts-p.last_ts)[0];
  return{id,title:L.name,glyph:L.id,cluster:L.key,sub:`Cluster lead · workers ${L.sats.map(s=>s[1]).join(', ')}`,state:ags.some(isActive)?'ACTIVE':'IDLE',
    invocations:ags.reduce((n,a)=>n+(a.invocations||0),0),last_event:last?`${last.callsign}: ${last.last_event}`:null,last_ts:last?last.last_ts:null}}
function selectAgent(id){S.sel=id;const c=id&&cardData(id);$('agentcard').style.display=c?'block':'none';if(c)renderAgentCard()}
function renderAgentCard(){const a=cardData(S.sel);if(!a)return;const col=CLUSTER[a.cluster];
  $('acGlyph').textContent=a.glyph;$('acGlyph').style.color=col;$('acGlyph').style.borderColor=col;$('acName').textContent=a.title;$('acRole').textContent=a.sub;
  $('acCluster').textContent=a.cluster;$('acState').textContent=a.state;$('acInv').textContent=fmt(a.invocations);$('acLast').textContent=a.last_event||'—';$('acAt').textContent=a.last_ts?hhmmss(a.last_ts):'—'}
$('acClose').onclick=()=>selectAgent(null);

/* ================= timeline + sparkline ================= */
const tl=$('tl'),tg=tl.getContext('2d'),sp=$('spark'),sg=sp.getContext('2d');
function fit(c,g){const r=c.getBoundingClientRect(),d=Math.min(2,devicePixelRatio||1);c.width=r.width*d;c.height=r.height*d;g.setTransform(d,0,0,d,0,0);return r}
const KIND_COL={DECISION:'#FF8A3D',EXECUTED:'#3DDC97',APPROVED:'#3DDC97',BLOCKED:'#FF4D6D',REJECTED:'#FF4D6D',REVIEW:'#FFB547',DEFERRED:'#6E7EA8',THROTTLED:'#FF4D6D',DRIFT:'#FFB547',CONTAINED:'#FF4D6D'};
function drawTimeline(){const r=fit(tl,tg),w=r.width,h=r.height,now=Date.now()/1000,span=120,x0=10,x1=w-120;
  tg.clearRect(0,0,w,h);const max=Math.max(5,...S.rate);tg.strokeStyle='rgba(61,123,255,0.9)';tg.lineWidth=1.4;tg.beginPath();
  S.rate.forEach((v,i)=>{const x=x0+(x1-x0)*(i+span-S.rate.length)/span,y=h-16-(h-46)*v/max;i?tg.lineTo(x,y):tg.moveTo(x,y)});tg.stroke();
  tg.fillStyle='rgba(61,123,255,0.07)';tg.lineTo(x1,h-16);tg.lineTo(x0+(x1-x0)*(span-S.rate.length)/span,h-16);tg.fill();
  tg.fillStyle='#6E7EA8';tg.font='9px "JetBrains Mono",monospace';for(let s=0;s<=span;s+=30){const x=x0+(x1-x0)*(span-s)/span;tg.fillText(hhmmss(now-s),x-22,h-4)}
  const lastLbl=[-999,-999];S.events.filter(e=>e.kind!=='WORK'&&now-e.ts<span).forEach(e=>{const x=x0+(x1-x0)*(1-(now-e.ts)/span);if(x<x0)return;
    const col=KIND_COL[e.kind]||'#8DB4FF',row=x-lastLbl[0]>=110?0:x-lastLbl[1]>=110?1:-1,y=10+Math.max(row,0)*12;
    tg.strokeStyle=col+'55';tg.beginPath();tg.moveTo(x,y+4);tg.lineTo(x,h-16);tg.stroke();
    tg.fillStyle=col;tg.beginPath();tg.moveTo(x,y-3);tg.lineTo(x+3,y);tg.lineTo(x,y+3);tg.lineTo(x-3,y);tg.fill();
    if(row>=0){lastLbl[row]=x;tg.fillStyle='#C9D4F5';tg.fillText(`${e.callsign} · ${e.kind}`,x+6,y+3)}});
  const rs=fit(sp,sg);sg.clearRect(0,0,rs.width,rs.height);const sm=Math.max(5,...S.rate);sg.strokeStyle='#3D7BFF';sg.lineWidth=1.5;sg.beginPath();
  S.rate.forEach((v,i)=>{const x=rs.width*i/119,y=rs.height-3-(rs.height-8)*v/sm;i?sg.lineTo(x,y):sg.moveTo(x,y)});sg.stroke()}

/* ================= data ================= */
// Map new swarm events onto the hierarchy: semantic traffic flows core -> lead -> worker, security workers flare
// green (cleared) or crimson (blocked) on the consensus verdict, remediation fires back into the stream.
function routeEvents(evs){if(S.lastEvTs==null){S.lastEvTs=Math.max(0,...evs.map(e=>e.ts));return}
  const neu=evs.filter(e=>e.ts>S.lastEvTs);if(!neu.length)return;S.lastEvTs=Math.max(...neu.map(e=>e.ts));
  const lead={1:'L1',2:'L2',3:'L3'},seen=new Set();
  for(const e of neu.slice(-40)){const L=lead[e.agent[0]],key=e.agent+e.kind;if(seen.has(key))continue;seen.add(key);
    if(e.kind==='DECISION'){S.secFlare={col:e.text.startsWith('BLOCK')?FLARE.bad:FLARE.ok,ts:Date.now()/1000};pulse('L3','core',CLUSTER.remediation,1.1)}
    else if(e.kind==='BLOCKED'||e.kind==='THROTTLED'||e.kind==='CONTAINED'){S.secFlare={col:FLARE.bad,ts:Date.now()/1000}}
    else if(['EXECUTED','APPROVED'].includes(e.kind)&&e.agent!=='3A'){pulse(e.agent,'L3',CLUSTER.remediation,.5);setTimeout(()=>pulse('L3','core',CLUSTER.remediation,.9),450)}
    else if(e.kind==='REVIEW'){pulse('L3','core','#FFB547',1.1)}
    else if(L&&L!=='L3'){pulse('core',L,CLUSTER[L==='L1'?'semantic':'security'],.6);setTimeout(()=>pulse(L,e.agent,CLUSTER[L==='L1'?'semantic':'security'],.45),550)}}}
function setPhase(kind){const p={DECISION:'GUARD',BLOCKED:'GUARD',REVIEW:'GUARD',EXECUTED:'COMMIT',APPROVED:'COMMIT',REJECTED:'GUARD',DEFERRED:'GUARD'}[kind]||'MAP';
  document.querySelectorAll('.phase').forEach(el=>el.classList.toggle('on',el.dataset.p===p))}
const DATA_LABEL=m=>!m?'IDLE':m==='dataset'?'SYNTHETIC DATA · OFFLINE REPLAY':m.startsWith('live-')?'LIVE DATA · '+m.slice(5).toUpperCase():'REAL DATA · '+m.toUpperCase();
async function refresh(){try{
  const [m,L,sw]=await Promise.all([api('/api/v1/metrics'),api('/api/v1/ledger?limit=60'),api('/api/v1/swarm/state?events=80')]);
  S.metrics=m;S.agents=sw.agents;S.events=sw.events;S.mode=sw.mode;routeEvents(sw.events);
  // live badge + top bar
  const s=m.stream||{};$('liveText').textContent=s.running?`LIVE · ${s.mode.toUpperCase()} @ ${s.rate}/S`:'LIVE · IDLE';$('liveBadge').classList.toggle('off',!s.running);
  const up=sw.uptime_s;$('tbUptime').textContent=`${Math.floor(up/86400)}D ${new Date(up*1000).toISOString().slice(11,19)}`;
  $('tbLoop').textContent=fmt(sw.counters.loops);$('tbAgents').textContent=`${String(sw.agents_online).padStart(2,'0')} / ${String(sw.agents.length).padStart(2,'0')}`;$('tbRecords').textContent=fmt(m.total_ingested);
  $('dataBadge').textContent=DATA_LABEL(s.running?s.mode:'');
  // rate + sparks for new records
  const now=performance.now();if(S.lastTotal!==null){S.rate.push(Math.max(0,(m.total_ingested-S.lastTotal)/((now-S.lastT)/1000)));if(S.rate.length>120)S.rate.shift()}
  S.lastTotal=m.total_ingested;S.lastT=now;const rnow=S.rate.at(-1)||0;$('rateNow').textContent=rnow.toFixed(0);
  const fresh=L.filter(r=>r.id>S.lastLedger);if(S.lastLedger)fresh.slice(0,40).forEach(r=>spawn(r.threats.some(t=>!t.startsWith('mass_assignment'))||r.outcome==='QUARANTINED'&&r.threats.length?'THREAT':r.outcome));
  if(S.lastLedger&&fresh.length){S.vaultTs=Date.now()/1000;pulse('core','VAULT',CLUSTER.remediation,.7)}
  S.lastLedger=Math.max(S.lastLedger,...L.map(r=>r.id),0);
  const trend=S.rate.length>10?S.rate.slice(-5).reduce((a,b)=>a+b,0)-S.rate.slice(-10,-5).reduce((a,b)=>a+b,0):0;
  $('fieldLine').textContent=`${fmt(m.total_ingested)} records · 3 clusters · 10 workers · ${rnow.toFixed(1)} signals/s · field ${trend>=0?'expanding':'contracting'}`;
  // readouts
  $('roConv').textContent=sw.conviction==null?'—':sw.conviction.toFixed(2);
  const nd=L.filter(r=>r.outcome!=='DUPLICATE');$('roCoh').innerHTML=(nd.length?(100*nd.filter(r=>r.tier==='T1-EXACT').length/nd.length).toFixed(1):'—')+'<small>%</small>';
  // right panel
  $('bigNum').textContent=fmt(m.canonical_events);$('bigSub').textContent=`+${fmt(m.ingest_last_10s)} last 10 s · avg ${m.avg_latency_ms} ms · ${fmt(m.learned_synonyms)} learned`;
  $('gSignals').textContent=fmt(m.total_ingested);$('gSignalsSub').textContent=`${rnow.toFixed(1)} / s`;$('gThreats').textContent=fmt(m.attacks_blocked);
  $('gDecisions').textContent=fmt(sw.counters.decisions);$('gActions').textContent=fmt(sw.counters.auto_executed+sw.counters.human_approved);
  $('gActionsSub').textContent=`human-gated ${fmt(sw.counters.human_approved)} · rejected ${fmt(sw.counters.human_rejected)}`;
  if(document.activeElement!==$('gateMode'))$('gateMode').value=sw.mode;
  const lastDec=[...sw.events].reverse().find(e=>e.kind!=='WORK');
  if(lastDec){$('evAgent').textContent=`${lastDec.agent} · ${lastDec.callsign}`;$('evKind').textContent=lastDec.kind;$('evTime').textContent=hhmmss(lastDec.ts);$('evText').textContent=lastDec.text;
    $('routing').textContent=`Now routing · ${lastDec.callsign} · ${lastDec.text}`;setPhase(lastDec.kind)}
  if(S.sel)renderAgentCard();
  setHTML($('agentList'),TREE.map(L=>`<button data-agent="${L.id}">${L.name} cluster lead</button>`+L.sats.map(([id,lbl])=>{const a=agentById(id);return `<button data-agent="${id}">${lbl}, worker of ${L.name}, ${a?a.state:'IDLE'}</button>`}).join('')).join(''));
  drawTimeline();
  // operations tiles + tables
  for(const k of ['total_ingested','canonical_events','auto_healed_drifts','attacks_blocked','avg_latency_ms','learned_synonyms'])$('m_'+k).textContent=k==='avg_latency_ms'?m[k]:fmt(m[k]);
  $('m_dlq_quarantined').textContent=`${m.dlq_quarantined} · ${m.dlq_human_review}`;
  $('m_intel').textContent=`${fmt(m.intel_hits)} · ${fmt(m.intel_indicators)}`;
  if(s.running&&!document.querySelector('#mode:focus,#rate:focus,#chaos:focus')){$('mode').value=s.mode;$('rate').value=s.rate;$('rateV').textContent=s.rate;$('chaos').value=Math.round(s.chaos_rate*100);$('chaosV').textContent=Math.round(s.chaos_rate*100)}
  $('streamInfo').textContent=s.mode?`sent ${s.sent} · mutated in flight ${s.mutated}`+(s.error?` · ${s.error}${s.fallback?' (fell back to offline dataset)':''}`:''):'';
  const rv=m.receivers||{};$('rcvInfo').textContent=(rv.syslog||rv.tail?.length)?`Sensor receivers: ${[rv.syslog,...(rv.tail||[]).map(p=>'tail '+p.split(/[\\/]/).pop())].filter(Boolean).join(' · ')} — received ${rv.received} · ingested ${rv.ingested} · dropped ${rv.dropped}`+(rv.last_error?` · last error: ${rv.last_error}`:''):'Sensor receivers: off (set SRDP_SYSLOG_PORT / SRDP_TAIL_PATHS)';
  setHTML($('ledger'),L.map(r=>{const extra=r.threats.length?`<span class="threat">${esc(r.threats.join(', '))}</span>`:esc(r.stripped_fields.filter(s=>s.reason!=='unmapped').map(s=>s.field).join(', ')||`${r.stripped_fields.length} stripped`);
    return `<tr tabindex="0" data-id="${esc(r.record_id)}"><td>${esc(r.source)}</td><td><span class="pill ${esc(r.outcome)}">${esc(r.outcome)}</span></td><td>${esc(r.tier)}</td><td>${r.confidence.toFixed(2)}</td><td>${r.latency_ms.toFixed(3)}</td><td>${extra}</td></tr>`}).join(''));
  await refreshGate();
}catch(e){netFail(e)}}

function gateTitle(c){if(!c)return['REVIEW','CONSEQUENTIAL'];const con=c.consensus||{};
  if(con.proposed==='AUTO_HEAL')return['SCHEMA PATCH','CONSEQUENTIAL'];
  if((c.security||{}).secrets?.length)return['SECRET EXPOSURE','CONSEQUENTIAL'];
  if((c.semantic||{}).unfillable_mandatory?.length)return['UNMAPPABLE RECORD','LOW IMPACT'];
  return['LOW-CONVICTION PATCH','CONSEQUENTIAL']}
async function refreshGate(){const rows=(await api('/api/v1/dlq/pending?limit=40')).filter(r=>r.status==='PENDING_HUMAN_REVIEW');
  $('gateCount').textContent=`${rows.length}${rows.length>=40?'+':''} awaiting you`;const admin=S.me&&S.me.role==='admin';
  const done=S.events.filter(e=>['APPROVED','REJECTED','DEFERRED'].includes(e.kind)).slice(-3).reverse();
  setHTML($('gateList'),rows.slice(0,6).map(r=>{const c=r.agent_consensus_data||{};const[t,imp]=gateTitle(c);const map=r.suggested_mapping||{};const nm=Object.keys(map).length;
    const conv=(c.semantic||{}).semantic_confidence;const why=((c.consensus||{}).reasons||[])[0]||r.reason;
    return `<div class="gcard"><div class="t"><span>${t}</span><span class="tag">REVIEW</span></div>
      <div class="m">● ${esc(r.record_id.slice(0,8))} · ${nm} mapping${nm===1?'':'s'}${conv!=null?' · conviction '+conv:''} · ${imp}<br>${esc(why).slice(0,90)}</div>
      <div class="acts"><button class="gbtn ap" data-gate="approve" data-id="${esc(r.record_id)}" aria-label="Approve ${t.toLowerCase()} ${esc(r.record_id.slice(0,8))}" ${admin&&nm?'':'disabled'} title="${admin?(nm?'Execute the swarm’s patch and replay':'No mapping proposed'):'Admin only'}">✓ APPROVE</button>
      <button class="gbtn" data-gate="defer" data-id="${esc(r.record_id)}" ${admin?'':'disabled'}>◷ DEFER</button>
      <button class="gbtn" data-gate="reject" data-id="${esc(r.record_id)}" ${admin?'':'disabled'}>✕ REJECT</button>
      <button class="gbtn" data-inspect="${esc(r.record_id)}" aria-label="Inspect record ${esc(r.record_id.slice(0,8))}" title="Open in the record inspector">⌕</button></div></div>`}).join('')
    +done.map(e=>`<div class="gcard done"><div class="t"><span>${esc(e.kind)} · ${esc(e.record_id.slice(0,8))}</span><span class="tag ok">✓ ${e.kind==='APPROVED'?'EXECUTED':esc(e.kind)}</span></div><div class="m">${esc(e.text)}</div></div>`).join('')
    ||'<div class="note">Nothing awaits you. Switch to GATED to approve every patch the swarm proposes.</div>')}

async function refreshSlow(){try{
  const v=await api('/api/v1/vault/verify-chain');$('vault').textContent=`${v.status} · ${fmt(v.records_checked)}`;$('vault').style.color=v.status==='SECURE'?'var(--ok)':'var(--bad)';
  $('roInt').innerHTML=(v.records_checked?(100*(v.records_checked-v.broken.length)/v.records_checked).toFixed(1):'100.0')+'<small>%</small>';
  const [g,D,IH,T]=await Promise.all([api('/api/v1/schema/registry'),api('/api/v1/dlq?limit=80'),api('/api/v1/intel/hits?limit=50'),api('/api/v1/security/telemetry')]);
  setHTML($('shields'),[['Merkle chain',T.merkle_chain_status,'tampering with any vaulted record'],['Injections blocked',fmt(T.blocked_injections),'SQLi, XSS, command injection, SSRF, prompt hijack'],
    ['Privilege fields stripped',fmt(T.blocked_mass_assignments),'role / is_admin / __proto__ smuggling'],['Structural bombs defused',fmt(T.structural_bombs_defused),'deeply nested or key-flood JSON'],
    ['Oversize payloads refused',fmt(T.oversize_payloads_rejected),'bodies over the size limit, before parsing'],['Replays blocked',fmt(T.replay_collisions_blocked),'byte-identical re-sends'],
    ['Requests throttled',fmt(T.perimeter_throttled),`floods and key brute force · ${T.banned_clients} client(s) banned now`],['ML flow attacks flagged',fmt(T.ml_flow_attacks_flagged),'DoS / scan / exploit flows (decision tree)'],
    ['Known attacks blocked instantly',fmt(T.known_attacks_blocked),`repeats of ${fmt(T.known_attacks_learned)} learned attack pattern(s), stopped on the fast path`],
    ['Schema drifts detected',fmt(T.schema_drifts_detected),'a known source changed its field layout'],
    ['Attacker keys contained',fmt(T.attackers_contained),T.contained_keys.length?`suspended now: ${T.contained_keys.join(', ')}`:'API keys suspended after repeated attacks'],
    ['Learning votes pending',fmt(T.quorum_pending),'new mappings waiting for 3 agreeing records']]
    .map(([k,v,w])=>`<tr><td>${esc(k)}</td><td style="${k==='Merkle chain'?'color:var(--'+(v==='VALID_INTACT'?'ok':'bad')+')':''}"><b>${esc(String(v))}</b></td><td class="mute">${esc(w)}</td></tr>`).join(''));
  setHTML($('intelHits'),IH.map(h=>`<tr tabindex="0" data-id="${esc(h.record_id)}"><td>${esc(h.record_id.slice(0,10))}</td><td class="threat">${esc(h.indicator)}</td><td>${esc(h.field)}</td><td>${esc(h.malware||'—')}</td><td>${esc(h.feed)}</td><td>${esc(h.source)}</td><td>${hhmmss(h.ts)}</td></tr>`).join('')||'<tr><td colspan="7" class="mute">No contact with known malware infrastructure. Refresh the intel, then stream records.</td></tr>');
  setHTML($('reg'),g.learned.map(r=>`<tr><td>${esc(r.alias)}</td><td>${esc(r.canonical)}</td><td>${esc(r.origin)}</td><td>${(+r.confidence).toFixed(2)}</td></tr>`).join('')||'<tr><td colspan="4" class="mute">No learned synonyms yet. Inject a Zeek shift.</td></tr>');
  setHTML($('dlq'),D.map(r=>`<tr tabindex="0" data-id="${esc(r.record_id)}"><td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td><td>${esc(r.reason)}</td><td>${esc(r.auditor_verdict||'—')}</td><td>${r.status==='QUARANTINED'?`<button class="b" data-heal="${esc(r.record_id)}">Heal</button>`:''}</td></tr>`).join(''));
}catch(e){netFail(e)}}

async function inspect(id){const d=await api('/api/v1/records/'+encodeURIComponent(id));$('insId').textContent=id;
  $('insRaw').textContent=JSON.stringify({payload:d.raw,vault:d.vault},null,2);
  $('insLin').textContent=JSON.stringify({lineage:d.lineage,dlq:d.dlq},null,2);
  $('insCan').textContent=d.canonical?JSON.stringify(d.canonical,null,2):'— not projected (quarantined, awaiting review, rejected or blocked) —'}

document.addEventListener('click',async e=>{const b=e.target.closest('button');try{
  if(b&&b.dataset.agent){selectAgent(b.dataset.agent);return}
  if(b&&b.dataset.dl){const r=await fetch(b.dataset.dl,{headers:{'X-API-Key':store.get()}});if(!r.ok)throw new Error(r.status);
    const a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download=b.dataset.name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);toast('Downloaded '+b.dataset.name);return}
  if(b&&b.dataset.gate){b.disabled=true;const r=await post('/api/v1/review/'+b.dataset.id,{action:b.dataset.gate});
    toast(b.dataset.gate==='approve'?`Approved · executed\nlearned ${JSON.stringify(r.learned||{})} · replayed ${r.replayed}`:`${b.dataset.gate}: ${r.status}`);refresh();refreshSlow();return}
  if(b&&b.dataset.inspect){inspect(b.dataset.inspect);$('insRaw').scrollIntoView({behavior:'smooth',block:'center'});return}
  if(b&&b.dataset.kind){const r=await post('/api/v1/chaos/inject',{kind:b.dataset.kind});spawn(r.outcome==='CANONICAL'?'CANONICAL':r.threats.length?'THREAT':'QUARANTINED',6);
    toast(`${b.textContent}: ${r.outcome} via ${r.tier}${r.reason?'\n'+r.reason:''}${r.threats.length?'\nthreats: '+r.threats.join(', '):''}`);inspect(r.record_id);refresh();return}
  if(b&&b.dataset.heal){e.stopPropagation();const r=await post('/api/v1/agent/investigate-and-heal/'+b.dataset.heal);toast(`Swarm verdict: ${r.status}\nlearned: ${JSON.stringify(r.learned||{})}`);inspect(b.dataset.heal);refresh();refreshSlow();return}
  const tr=e.target.closest('tr[data-id]');if(tr&&!b)inspect(tr.dataset.id);
}catch(err){toast('Error: '+err.message)}});
document.addEventListener('keydown',e=>{const tr=e.target.closest&&e.target.closest('tr[data-id]');if(tr&&e.key==='Enter')inspect(tr.dataset.id);if(e.key==='Escape')selectAgent(null)});
$('intelRefresh').onclick=async()=>{$('intelRefresh').disabled=true;$('intelInfo').textContent='Downloading Feodo + URLhaus…';
  try{const r=await post('/api/v1/intel/refresh');$('intelInfo').textContent=`${fmt(r.indicators)} indicators (feodo ${fmt(r.by_feed.feodo||0)}, urlhaus ${fmt(r.by_feed.urlhaus||0)}); ${fmt(r.excluded_shared_platforms_or_invalid)} shared-platform or invalid entries skipped`;refreshSlow()}
  catch(e){$('intelInfo').textContent='Error: '+e.message}finally{$('intelRefresh').disabled=false}};
$('gateMode').onchange=async e=>{try{const r=await post('/api/v1/swarm/mode',{mode:e.target.value});toast(`Autonomy: ${r.mode.toUpperCase()}${r.mode==='gated'?'\nThe swarm decides; nothing executes without you.':'\nConviction-grade patches execute autonomously.'}`)}catch(err){toast('Error: '+err.message);refresh()}};
$('rate').oninput=e=>$('rateV').textContent=e.target.value;$('chaos').oninput=e=>$('chaosV').textContent=e.target.value;
$('start').onclick=async()=>{try{await post('/api/v1/stream/start',{mode:$('mode').value,rate:+$('rate').value,chaos_rate:$('chaos').value/100});refresh()}catch(e){toast('Error: '+e.message)}};
$('stop').onclick=$('pauseStream').onclick=async()=>{try{await post('/api/v1/stream/stop');refresh()}catch(e){toast('Error: '+e.message)}};
$('verify').onclick=async()=>{await refreshSlow();toast('Merkle chain: '+$('vault').textContent)};
$('heal').onclick=async()=>{$('heal').disabled=true;try{const r=await post('/api/v1/agent/heal-all');toast(`Swarm pass complete\ninvestigated ${r.investigated} · replayed ${r.replayed} · blocked ${r.blocked} · still quarantined ${r.still_quarantined} · awaiting human review ${r.pending_human_review??0}\nlearned: ${JSON.stringify(r.learned)}`);refresh();refreshSlow()}catch(e){toast('Error: '+e.message)}finally{$('heal').disabled=false}};
$('loginForm').addEventListener('submit',e=>{e.preventDefault();signIn($('keyInput').value.trim())});
$('login').addEventListener('cancel',e=>e.preventDefault());
$('logout').onclick=()=>{store.set('');S.me=null;showLogin()};
setInterval(()=>{$('clock').textContent=new Date().toTimeString().slice(0,8)},1000);
resize();requestAnimationFrame(frame);
store.get()?signIn(store.get()):showLogin();
</script></body></html>"""
