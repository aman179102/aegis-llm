"""Self-contained live observability dashboard HTML for AegisLLM."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisLLM — AI Firewall, PII Redactor & Cost Control Proxy</title>
<style>
  :root {
    --bg: #0b0f17; --card: #121826; --border: #1f2a3d;
    --text: #e5edf7; --muted: #8ea0b8; --accent: #38bdf8;
    --green: #22c55e; --amber: #f59e0b; --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 28px 20px 56px; }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
  .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
  .pill { background: rgba(56,189,248,0.12); color: var(--accent); border: 1px solid rgba(56,189,248,0.3); padding: 6px 12px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; }
  .k-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }
  .k-val { font-size: 1.7rem; font-weight: 700; margin-top: 6px; }
  .section-title { font-size: 1rem; font-weight: 600; margin: 24px 0 12px; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; font-size: 0.86rem; }
  th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
  .ok { background: rgba(34,197,94,0.14); color: var(--green); }
  .warn { background: rgba(245,158,11,0.14); color: var(--amber); }
  .bad { background: rgba(239,68,68,0.14); color: var(--red); }
  .bar-bg { background: #1c2536; height: 8px; border-radius: 999px; overflow: hidden; margin-top: 8px; }
  .bar-fill { background: var(--accent); height: 100%; transition: width 0.2s ease; }
  footer { margin-top: 28px; color: var(--muted); font-size: 0.8rem; }
  a { color: var(--accent); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AegisLLM Gateway</h1>
      <div class="sub">Real-Time PII/Secret Redactor, Prompt-Injection Firewall &amp; Per-Tenant Cost Ledger</div>
    </div>
    <span class="pill" id="mode-pill">OpenAI-Compatible Proxy · /v1/chat/completions</span>
  </header>

  <section class="grid">
    <div class="card"><div class="k-label">Total Requests</div><div class="k-val" id="s-req">0</div></div>
    <div class="card"><div class="k-label">Secrets / PII Redacted</div><div class="k-val" id="s-red">0</div></div>
    <div class="card"><div class="k-label">Blocked Injections</div><div class="k-val" id="s-inj">0</div></div>
    <div class="card"><div class="k-label">Total Spend (USD)</div><div class="k-val" id="s-usd">$0.0000</div></div>
  </section>

  <div class="section-title">Tenant Spend &amp; Budget Caps</div>
  <div class="grid" id="tenants-grid"></div>

  <div class="section-title">Live Audit Trail</div>
  <table>
    <thead>
      <tr>
        <th>Time</th><th>Tenant</th><th>Model</th><th>Action</th><th>Redactions</th><th>Tokens</th><th>Cost</th><th>Latency</th>
      </tr>
    </thead>
    <tbody id="logs-body"></tbody>
  </table>

  <footer>
    Built by <a href="https://aman179102.netlify.app/" target="_blank" rel="noopener">Aman Kumar (@aman179102)</a> · Auto-refreshes every 4s
  </footer>
</div>
<script>
async function refresh() {
  const [stats, tenants, logs] = await Promise.all([
    fetch('/api/stats').then(r => r.json()),
    fetch('/api/tenants').then(r => r.json()),
    fetch('/api/logs?limit=25').then(r => r.json()),
  ]);
  document.getElementById('s-req').textContent = stats.total_requests;
  document.getElementById('s-red').textContent = stats.total_redactions;
  document.getElementById('s-inj').textContent = stats.blocked_injections;
  document.getElementById('s-usd').textContent = '$' + Number(stats.total_cost_usd).toFixed(4);

  const tg = document.getElementById('tenants-grid');
  tg.innerHTML = tenants.length ? tenants.map(t => {
    const pct = t.budget_usd > 0 ? Math.min(100, (t.spent_usd / t.budget_usd) * 100) : 0;
    return `<div class="card">
      <div class="k-label">${t.tenant}</div>
      <div style="margin-top:6px;font-weight:700">$${t.spent_usd.toFixed(4)} / $${t.budget_usd.toFixed(2)}</div>
      <div class="bar-bg"><div class="bar-fill" style="width:${pct}%"></div></div>
    </div>`;
  }).join('') : '<div class="card"><div class="k-label">No tenant traffic yet</div></div>';

  const lb = document.getElementById('logs-body');
  lb.innerHTML = logs.map(l => {
    const cls = l.action.startsWith('blocked') ? 'bad' : (l.redactions > 0 ? 'warn' : 'ok');
    const ts = new Date(l.created_at * 1000).toLocaleTimeString();
    return `<tr>
      <td>${ts}</td>
      <td>${l.tenant}</td>
      <td>${l.model}</td>
      <td><span class="tag ${cls}">${l.action}</span></td>
      <td>${l.redactions}</td>
      <td>${l.prompt_tokens + l.completion_tokens}</td>
      <td>$${Number(l.cost_usd).toFixed(5)}</td>
      <td>${l.latency_ms} ms</td>
    </tr>`;
  }).join('');
}
refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>
"""
