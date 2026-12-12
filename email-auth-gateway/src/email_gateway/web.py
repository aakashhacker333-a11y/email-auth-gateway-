"""FastAPI Web UI and REST API for Email Header Analysis and SPF/DKIM/DMARC Verification."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict, Literal, Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from email_gateway import __version__
from email_gateway.analyzer import verify_email_message
from email_gateway.config import DEFAULT_DOMAIN, SAMPLES_DIR, ZONES_DIR
from email_gateway.dns_records import DNSZoneStore
from email_gateway.gateway import initialize_gateway, update_dmarc_policy

app = FastAPI(
    title="Secure Email Authentication Gateway",
    description="SPF, DKIM, and DMARC verification gateway with web-based raw header analyzer.",
    version=__version__,
)


class AnalyzeRequest(BaseModel):
    """Request payload for raw email or header authentication analysis."""

    raw_email: str = Field(min_length=1, description="Raw RFC 5322 email or header block.")
    client_ip: Optional[str] = Field(default=None, description="Optional sending IP override.")
    mail_from: Optional[str] = Field(default=None, description="Optional SMTP MAIL FROM override.")
    use_public_dns: bool = Field(default=False, description="Fallback to public DNS via dnspython.")


class DmarcPolicyUpdateRequest(BaseModel):
    """Request payload to transition DMARC policy mode."""

    domain: str = Field(default=DEFAULT_DOMAIN)
    policy: Literal["none", "quarantine", "reject"]
    adkim: Literal["r", "s"] = "s"
    aspf: Literal["r", "s"] = "s"


def _ensure_initialized_dns(use_public_dns: bool = False) -> DNSZoneStore:
    dns_path = ZONES_DIR / "dns_store.json"
    if not dns_path.exists():
        initialize_gateway()
    return DNSZoneStore.load(dns_path, use_public_dns_fallback=use_public_dns)


@app.get("/health", tags=["Operations"])
def health() -> Dict[str, Any]:
    """Service liveness and DNS store readiness."""
    dns_store = _ensure_initialized_dns()
    return {
        "status": "healthy",
        "version": __version__,
        "configured_txt_domains": sorted(dns_store.txt_records.keys()),
    }


@app.get("/api/dns-records", tags=["DNS"])
def get_dns_records() -> Dict[str, Any]:
    """Return currently published local SPF, DKIM, and DMARC DNS records."""
    dns_store = _ensure_initialized_dns()
    return {
        "txt_records": dns_store.txt_records,
        "a_records": dns_store.a_records,
        "mx_records": dns_store.mx_records,
    }


@app.get("/api/samples", tags=["Samples"])
def list_sample_emails() -> Dict[str, str]:
    """Return built-in sample .eml payloads if generated."""
    samples: Dict[str, str] = {}
    if SAMPLES_DIR.exists():
        for eml in sorted(SAMPLES_DIR.glob("*.eml")):
            samples[eml.stem] = eml.read_text(encoding="utf-8", errors="replace")
    return samples


@app.post("/api/analyze", tags=["Analysis"])
def analyze_email(payload: AnalyzeRequest) -> Dict[str, Any]:
    """Parse raw email headers and run live SPF, DKIM, and DMARC evaluation."""
    dns_store = _ensure_initialized_dns(use_public_dns=payload.use_public_dns)
    report = verify_email_message(
        raw_email=payload.raw_email,
        dns_store=dns_store,
        client_ip=payload.client_ip or None,
        mail_from=payload.mail_from or None,
    )
    return asdict(report)


@app.post("/api/dmarc-policy", tags=["DNS"])
def set_dmarc_policy(payload: DmarcPolicyUpdateRequest) -> Dict[str, str]:
    """Update DMARC policy record (none -> quarantine -> reject)."""
    _ensure_initialized_dns()
    record = update_dmarc_policy(
        policy=payload.policy,
        domain=payload.domain,
        adkim=payload.adkim,
        aspf=payload.aspf,
    )
    return {"domain": payload.domain, "dmarc_record": record}


_HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Email Authentication Gateway — SPF / DKIM / DMARC Analyzer</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --pass: #22c55e;
      --fail: #ef4444;
      --warn: #f59e0b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5;
    }
    .container { max-width: 1120px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 1.65rem; }
    p.subtitle { margin: 0 0 20px; color: var(--muted); }
    .grid { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 20px; }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 10px; padding: 18px;
    }
    textarea, input, select {
      width: 100%; background: #0b1220; color: var(--text);
      border: 1px solid var(--border); border-radius: 6px; padding: 10px;
      font-family: ui-monospace, Consolas, monospace; font-size: 0.85rem;
    }
    textarea { min-height: 240px; resize: vertical; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
    button {
      background: var(--accent); color: #082f49; border: none; border-radius: 6px;
      padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 0.86rem;
    }
    button.secondary { background: #334155; color: var(--text); }
    button:hover { opacity: 0.92; }
    .badge {
      display: inline-block; padding: 3px 9px; border-radius: 999px;
      font-size: 0.78rem; font-weight: 700; text-transform: uppercase;
    }
    .pass { background: rgba(34,197,94,0.18); color: #4ade80; }
    .fail { background: rgba(239,68,68,0.18); color: #f87171; }
    .warn { background: rgba(245,158,11,0.18); color: #fbbf24; }
    .kv { display: flex; justify-content: space-between; border-bottom: 1px solid var(--border); padding: 7px 0; font-size: 0.88rem; }
    pre {
      background: #0b1220; border: 1px solid var(--border); border-radius: 6px;
      padding: 10px; overflow-x: auto; font-size: 0.8rem; white-space: pre-wrap;
    }
    .label { color: var(--muted); font-size: 0.8rem; display: block; margin-bottom: 4px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Secure Email Authentication Gateway</h1>
    <p class="subtitle">Analyze raw email headers &amp; verify SPF, DKIM, and DMARC alignment in real time.</p>

    <div class="grid">
      <div class="card">
        <span class="label">Load Sample Email Scenario</span>
        <div class="btn-row" id="sampleButtons"></div>

        <span class="label">Raw Email / Headers (RFC 5322)</span>
        <textarea id="rawEmail" placeholder="Paste raw email headers or full .eml content here..."></textarea>

        <div class="row">
          <div>
            <span class="label">Client IP Override (optional)</span>
            <input id="clientIp" placeholder="e.g., 203.0.113.10 or 192.0.2.99" />
          </div>
          <div>
            <span class="label">MAIL FROM Override (optional)</span>
            <input id="mailFrom" placeholder="e.g., bounce@example-corp.com" />
          </div>
        </div>

        <div class="btn-row" style="margin-top: 14px;">
          <button onclick="runAnalysis()">Analyze &amp; Verify Email</button>
          <select id="dmarcPolicySelect" style="width: auto;">
            <option value="none">DMARC p=none (Monitor)</option>
            <option value="quarantine">DMARC p=quarantine</option>
            <option value="reject" selected>DMARC p=reject (Enforce)</option>
          </select>
          <button class="secondary" onclick="applyDmarcPolicy()">Update DMARC Policy</button>
        </div>
      </div>

      <div class="card">
        <h3 style="margin-top:0;">Authentication Summary</h3>
        <div id="summaryPanel" style="color: var(--muted);">Select a sample or paste headers and click <strong>Analyze &amp; Verify Email</strong>.</div>
      </div>
    </div>

    <div class="card" style="margin-top: 20px;">
      <h3 style="margin-top:0;">Parsed Headers &amp; Generated <code>Authentication-Results</code></h3>
      <pre id="detailsPre">Waiting for analysis...</pre>
    </div>
  </div>

  <script>
    let samples = {};

    async function loadSamples() {
      const resp = await fetch('/api/samples');
      samples = await resp.json();
      const container = document.getElementById('sampleButtons');
      container.innerHTML = '';
      for (const key of Object.keys(samples)) {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.textContent = key.replaceAll('_', ' ');
        btn.onclick = () => {
          document.getElementById('rawEmail').value = samples[key];
          runAnalysis();
        };
        container.appendChild(btn);
      }
      const firstKey = Object.keys(samples)[0];
      if (firstKey) {
        document.getElementById('rawEmail').value = samples[firstKey];
        runAnalysis();
      }
    }

    function badgeClass(val) {
      if (val === 'pass' || val === 'TRUSTED') return 'pass';
      if (val === 'fail' || val === 'REJECT' || val === 'reject') return 'fail';
      return 'warn';
    }

    async function runAnalysis() {
      const raw_email = document.getElementById('rawEmail').value;
      const client_ip = document.getElementById('clientIp').value.trim() || null;
      const mail_from = document.getElementById('mailFrom').value.trim() || null;
      const resp = await fetch('/api/analyze', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ raw_email, client_ip, mail_from })
      });
      const data = await resp.json();

      const warningsHtml = data.security_warnings.length
        ? `<ul style="color:#fbbf24;padding-left:18px;margin:8px 0;">${data.security_warnings.map(w => `<li>${w}</li>`).join('')}</ul>`
        : `<div style="color:#4ade80;margin-top:8px;">No header anomalies detected.</div>`;

      document.getElementById('summaryPanel').innerHTML = `
        <div class="kv"><span>Overall Verdict</span><span class="badge ${badgeClass(data.overall_verdict)}">${data.overall_verdict}</span></div>
        <div class="kv"><span>From Domain</span><span>${data.header_from_domain || 'n/a'}</span></div>
        <div class="kv"><span>Client IP</span><span>${data.client_ip || 'n/a'}</span></div>
        <div class="kv"><span>SPF (${data.spf.domain})</span><span class="badge ${badgeClass(data.spf.result)}">${data.spf.result}</span></div>
        <div class="kv"><span>DKIM (d=${data.dkim.signing_domain || 'none'})</span><span class="badge ${badgeClass(data.dkim.result)}">${data.dkim.result}</span></div>
        <div class="kv"><span>DMARC (p=${data.dmarc.policy_applied || 'none'})</span><span class="badge ${badgeClass(data.dmarc.result)}">${data.dmarc.result} -> ${data.dmarc.disposition}</span></div>
        <div class="kv"><span>Alignment</span><span>SPF: ${data.dmarc.spf_aligned} | DKIM: ${data.dmarc.dkim_aligned}</span></div>
        <div style="margin-top:10px;font-size:0.84rem;color:var(--muted);">Security Warnings:</div>
        ${warningsHtml}
      `;

      document.getElementById('detailsPre').textContent =
        data.authentication_results_header + "\\n\\n" + JSON.stringify(data.parsed_headers, null, 2);
    }

    async function applyDmarcPolicy() {
      const policy = document.getElementById('dmarcPolicySelect').value;
      const adkim = policy === 'none' ? 'r' : 's';
      const aspf = policy === 'none' ? 'r' : 's';
      await fetch('/api/dmarc-policy', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ policy, adkim, aspf })
      });
      runAnalysis();
    }

    loadSamples();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse, tags=["Web UI"])
def home() -> HTMLResponse:
    """Serve the interactive web-based email header & authentication analyzer."""
    _ensure_initialized_dns()
    return HTMLResponse(content=_HTML_PAGE)
