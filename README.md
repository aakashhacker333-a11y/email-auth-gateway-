# Secure Email Authentication Gateway (SPF, DKIM & DMARC)

A complete email authentication gateway, DNS record manager, CLI verifier, and web-based raw email header analyzer implementing **SPF (RFC 7208)**, **DKIM (RFC 6376)**, **DMARC (RFC 7489)**, and **Authentication-Results (RFC 8601)**.

## Project Structure

```text
email-auth-gateway/
├── keys/
│   ├── selector1.private.pem              # 2048-bit RSA DKIM private signing key
│   ├── selector1.public.pem               # 2048-bit RSA DKIM public verification key
│   └── tp1.*.pem                          # Third-party test keypair for alignment demos
├── zones/
│   ├── dns_store.json                     # Authoritative local DNS store (TXT, A, MX)
│   └── example-corp.com.zone              # Standard BIND zone export (SPF, DKIM, DMARC)
├── samples/
│   ├── legitimate_signed.eml              # Authorized IP + valid DKIM + aligned domains
│   ├── spoofed_ip_phish.eml               # Unauthorized sender + spoofed Reply-To
│   ├── tampered_body.eml                  # Body modified after DKIM signing
│   └── unaligned_vendor.eml               # Valid third-party SPF/DKIM, fails DMARC alignment
├── reports/
│   ├── dmarc_rua_monitoring.json          # Aggregate DMARC RUA report from p=none phase
│   └── gateway_verification_report.md     # Phase 1 (p=none) vs Phase 2 (p=reject) results
├── src/
│   └── email_gateway/
│       ├── config.py                      # Paths, domain defaults, authorized IP ranges
│       ├── dns_records.py                 # DNS store, BIND zone exporter, record builders
│       ├── spf.py                         # RFC 7208 SPF evaluator (ip4, ip6, a, mx, include)
│       ├── dkim_manager.py                # RSA key generation, dkimpy signing & verification
│       ├── dmarc.py                       # Relaxed/strict alignment, policy evaluation, RUA
│       ├── analyzer.py                    # Raw header parser, forensic warnings, Auth-Results
│       ├── gateway.py                     # Domain setup & phased DMARC rollout orchestrator
│       ├── cli.py                         # Command-line verification & management tool
│       └── web.py                         # FastAPI web header analyzer UI & REST API
├── tests/
│   └── test_gateway.py                    # Automated pytest unit & API tests
├── pyproject.toml
└── requirements.txt
```

## Configured DNS Records (`example-corp.com`)

- **SPF (`@`):**
  `v=spf1 ip4:203.0.113.10/32 ip4:198.51.100.0/24 ip6:2001:db8:1::/48 -all`
- **DKIM (`selector1._domainkey`):**
  2048-bit RSA public key published as `v=DKIM1; k=rsa; p=...` in `zones/example-corp.com.zone`.
- **DMARC (`_dmarc`) Phased Rollout:**
  1. **Monitoring Mode:** `v=DMARC1; p=none; adkim=r; aspf=r; pct=100; rua=mailto:dmarc-reports@example-corp.com; ruf=mailto:dmarc-forensics@example-corp.com`
  2. **Enforcement Mode:** `v=DMARC1; p=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc-reports@example-corp.com; ruf=mailto:dmarc-forensics@example-corp.com`

## Quickstart

### 1. Run Phased DMARC Rollout Demo (CLI)

```powershell
cd C:\Users\khadk\.gemini\antigravity\scratch\email-auth-gateway
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m email_gateway.cli rollout-demo
```

### 2. Verify or Analyze a Raw Email via CLI

```powershell
.\.venv\Scripts\python.exe -m email_gateway.cli verify-email --input samples\legitimate_signed.eml
.\.venv\Scripts\python.exe -m email_gateway.cli analyze-header --input samples\spoofed_ip_phish.eml
```

### 3. Launch the Web-Based Header Analyzer UI

```powershell
.\.venv\Scripts\python.exe -m uvicorn email_gateway.web:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser to inspect DNS records, paste raw email headers, switch DMARC policy modes, and view real-time SPF/DKIM/DMARC verdicts.

### 4. Run Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests
```
