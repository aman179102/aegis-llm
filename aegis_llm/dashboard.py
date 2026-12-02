"""Self-contained live observability dashboard HTML for AegisLLM."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisLLM — AI Firewall, PII Redactor &amp; Cost Control Proxy</title>
<style>
  :root {
    --bg: #080c14;
    --surface: #0f1623;
    --surface-2: #151e2e;
    --border: #1e293b;
    --border-soft: rgba(148, 163, 184, 0.14);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-soft: rgba(56, 189, 248, 0.12);
    --green: #22c55e;
    --green-soft: rgba(34, 197, 94, 0.14);
    --amber: #f59e0b;
    --amber-soft: rgba(245, 158, 11, 0.14);
    --red: #ef4444;
    --red-soft: rgba(239, 68, 68, 0.14);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: radial-gradient(1200px 600px at 10% -10%, rgba(56, 189, 248, 0.08), transparent 60%), var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1220px; margin: 0 auto; padding: 28px 20px 56px; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 16px;
    margin-bottom: 24px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 40px;
    height: 40px;
    border-radius: 10px;
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.22), rgba(34, 197, 94, 0.16));
    border: 1px solid rgba(56, 189, 248, 0.35);
    display: grid;
    place-items: center;
    color: var(--accent);
    flex-shrink: 0;
  }
  h1 { margin: 0; font-size: 1.45rem; font-weight: 700; letter-spacing: -0.025em; }
  .sub { color: var(--muted); font-size: 0.88rem; margin-top: 2px; }
  .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--accent-soft);
    color: var(--accent);
    border: 1px solid rgba(56, 189, 248, 0.28);
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 600;
    white-space: nowrap;
  }
  .pill.ok { background: var(--green-soft); color: var(--green); border-color: rgba(34, 197, 94, 0.3); }
  .pill.warn { background: var(--amber-soft); color: var(--amber); border-color: rgba(245, 158, 11, 0.3); }
  .pill.neutral { background: var(--surface-2); color: var(--muted); border-color: var(--border); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  }
  .kpi-card { position: relative; overflow: hidden; }
  .kpi-card::before {
    content: "";
    position: absolute;
    inset: 0 auto 0 0;
    width: 3px;
    background: var(--accent);
    opacity: 0.85;
  }
  .kpi-card.kpi-warn::before { background: var(--amber); }
  .kpi-card.kpi-bad::before { background: var(--red); }
  .kpi-card.kpi-ok::before { background: var(--green); }
  .k-label {
    color: var(--muted);
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .k-val {
    font-size: 1.75rem;
    font-weight: 700;
    margin-top: 6px;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.02em;
  }

  .section-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin: 26px 0 12px;
  }
  .section-title { font-size: 0.98rem; font-weight: 600; margin: 0; letter-spacing: -0.01em; }
  .section-meta { color: var(--muted); font-size: 0.78rem; }

  .curl-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
    margin-bottom: 24px;
  }
  .curl-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 10px;
  }
  .copy-btn {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 12px;
    font-size: 0.76rem;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .copy-btn:hover { border-color: var(--accent); background: rgba(56, 189, 248, 0.08); }
  pre.curl-code {
    margin: 0;
    padding: 12px 14px;
    border-radius: 8px;
    background: #060910;
    border: 1px solid var(--border-soft);
    color: #cbd5e1;
    font-family: var(--mono);
    font-size: 0.78rem;
    overflow-x: auto;
    line-height: 1.55;
  }

  .tenant-row { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
  .tenant-pct { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }
  .tenant-spend { margin-top: 6px; font-weight: 700; font-size: 1.02rem; font-variant-numeric: tabular-nums; }
  .bar-bg { background: #1a2436; height: 8px; border-radius: 999px; overflow: hidden; margin-top: 10px; }
  .bar-fill { background: var(--accent); height: 100%; border-radius: 999px; transition: width 0.25s ease; }
  .bar-fill.warn { background: var(--amber); }
  .bar-fill.bad { background: var(--red); }

  .table-wrap {
    width: 100%;
    overflow-x: auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; min-width: 760px; }
  th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border); }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: rgba(148, 163, 184, 0.04); }
  th {
    color: var(--muted);
    font-weight: 600;
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    background: rgba(15, 22, 35, 0.8);
  }
  .mono { font-family: var(--mono); font-size: 0.8rem; font-variant-numeric: tabular-nums; }
  .tag {
    display: inline-flex;
    align-items: center;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.73rem;
    font-weight: 600;
    font-family: var(--mono);
  }
  .tag.ok { background: var(--green-soft); color: var(--green); }
  .tag.warn { background: var(--amber-soft); color: var(--amber); }
  .tag.bad { background: var(--red-soft); color: var(--red); }
  .empty-row { text-align: center; color: var(--muted); padding: 26px 14px; }

  footer {
    margin-top: 30px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    color: var(--muted);
    font-size: 0.8rem;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
      </div>
      <div>
        <h1>AegisLLM Gateway</h1>
        <div class="sub">Real-Time PII/Secret Redactor, Prompt-Injection Firewall &amp; Per-Tenant Cost Ledger</div>
      </div>
    </div>
    <div class="badges">
      <span class="pill ok" id="health-pill"><span class="dot"></span> Healthy</span>
      <span class="pill neutral" id="policy-pill">Firewall: block · PII: ON</span>
      <span class="pill" id="mode-pill">OpenAI-Compatible · /v1/chat/completions</span>
    </div>
  </header>

  <section class="grid">
    <div class="card kpi-card"><div class="k-label">Total Requests</div><div class="k-val" id="s-req">0</div></div>
    <div class="card kpi-card kpi-warn"><div class="k-label">Secrets / PII Redacted</div><div class="k-val" id="s-red">0</div></div>
    <div class="card kpi-card kpi-bad"><div class="k-label">Blocked Injections</div><div class="k-val" id="s-inj">0</div></div>
    <div class="card kpi-card kpi-ok"><div class="k-label">Total Spend (USD)</div><div class="k-val" id="s-usd">$0.0000</div></div>
  </section>

  <section class="curl-card">
    <div class="curl-top">
      <div>
        <div class="section-title">Quick Test (Drop-in OpenAI Endpoint)</div>
        <div class="section-meta">Send a request with PII or injection payloads to inspect redaction &amp; firewall headers</div>
      </div>
      <button class="copy-btn" id="copy-curl-btn" type="button">Copy cURL</button>
    </div>
    <pre class="curl-code" id="curl-snippet"></pre>
  </section>

  <div class="section-head">
    <h2 class="section-title">Tenant Spend &amp; Budget Caps</h2>
    <span class="section-meta">Enforced per <span class="mono">X-Aegis-Tenant</span> header</span>
  </div>
  <div class="grid" id="tenants-grid"></div>

  <div class="section-head">
    <h2 class="section-title">Live Audit Trail</h2>
    <span class="section-meta" id="refresh-status">Auto-refreshes every 4s</span>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Time</th><th>Tenant</th><th>Model</th><th>Action</th><th>Risk</th><th>Redactions</th><th>Tokens</th><th>Cost</th><th>Latency</th>
        </tr>
      </thead>
      <tbody id="logs-body"></tbody>
    </table>
  </div>

  <footer>
    <span>Built by <a href="https://aman179102.netlify.app/" target="_blank" rel="noopener">Aman Kumar (@aman179102)</a></span>
    <span>Endpoints: <span class="mono">/v1/chat/completions</span> · <span class="mono">/healthz</span> · <span class="mono">/api/stats</span></span>
  </footer>
</div>
<script>
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const curlCmd = `curl -sS ${window.location.origin}/v1/chat/completions \\\\
  -H "Content-Type: application/json" \\\\
  -H "X-Aegis-Tenant: payments-team" \\\\
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Email invoice to alice@acme.io"}]}'`;
document.getElementById('curl-snippet').textContent = curlCmd;

document.getElementById('copy-curl-btn').addEventListener('click', async () => {
  const btn = document.getElementById('copy-curl-btn');
  try {
    await navigator.clipboard.writeText(curlCmd);
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = 'Copy cURL'; }, 1600);
  } catch {
    btn.textContent = 'Copy failed';
    setTimeout(() => { btn.textContent = 'Copy cURL'; }, 1600);
  }
});

async function refresh() {
  const [health, stats, tenants, logs] = await Promise.all([
    fetch('/healthz').then(r => r.json()).catch(() => null),
    fetch('/api/stats').then(r => r.json()),
    fetch('/api/tenants').then(r => r.json()),
    fetch('/api/logs?limit=25').then(r => r.json()),
  ]);

  if (health) {
    const modeLabel = health.mock_mode ? 'Mock Mode' : 'Live Upstream';
    const piiLabel = health.redact_pii ? 'ON' : 'OFF';
    document.getElementById('policy-pill').textContent = `Firewall: ${health.injection_mode} · PII: ${piiLabel} · ${modeLabel}`;
  }

  document.getElementById('s-req').textContent = stats.total_requests;
  document.getElementById('s-red').textContent = stats.total_redactions;
  document.getElementById('s-inj').textContent = stats.blocked_injections;
  document.getElementById('s-usd').textContent = '$' + Number(stats.total_cost_usd).toFixed(4);

  const tg = document.getElementById('tenants-grid');
  tg.innerHTML = tenants.length ? tenants.map(t => {
    const pct = t.budget_usd > 0 ? Math.min(100, (t.spent_usd / t.budget_usd) * 100) : 0;
    const barCls = pct >= 90 ? 'bad' : (pct >= 70 ? 'warn' : '');
    return `<div class="card">
      <div class="tenant-row">
        <div class="k-label">${esc(t.tenant)}</div>
        <span class="tenant-pct">${pct.toFixed(1)}%</span>
      </div>
      <div class="tenant-spend">$${Number(t.spent_usd).toFixed(4)} <span style="color:var(--muted);font-weight:500">/ $${Number(t.budget_usd).toFixed(2)}</span></div>
      <div class="bar-bg"><div class="bar-fill ${barCls}" style="width:${pct}%"></div></div>
    </div>`;
  }).join('') : '<div class="card"><div class="k-label">No tenant traffic yet</div><div class="sub">Send a request with X-Aegis-Tenant to populate budgets.</div></div>';

  const lb = document.getElementById('logs-body');
  lb.innerHTML = logs.length ? logs.map(l => {
    const cls = l.action.startsWith('blocked') ? 'bad' : (l.redactions > 0 || l.action.startsWith('flagged') ? 'warn' : 'ok');
    const ts = new Date(l.created_at * 1000).toLocaleTimeString();
    const risk = l.risk_score ? `${l.risk_score}/100` : '0';
    return `<tr>
      <td class="mono">${esc(ts)}</td>
      <td><strong>${esc(l.tenant)}</strong></td>
      <td class="mono">${esc(l.model)}</td>
      <td><span class="tag ${cls}">${esc(l.action)}</span></td>
      <td class="mono">${esc(risk)}</td>
      <td class="mono">${esc(l.redactions)}</td>
      <td class="mono">${Number(l.prompt_tokens) + Number(l.completion_tokens)}</td>
      <td class="mono">$${Number(l.cost_usd).toFixed(5)}</td>
      <td class="mono">${Number(l.latency_ms).toFixed(1)} ms</td>
    </tr>`;
  }).join('') : '<tr><td colspan="9" class="empty-row">No audit events recorded yet.</td></tr>';
}
refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>
"""
