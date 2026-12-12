# Secure Email Authentication Gateway Verification Report

## 1. Configured DNS Records (`example-corp.com`)

- **SPF Record (`example-corp.com`):** `v=spf1 ip4:203.0.113.10/32 ip4:198.51.100.0/24 ip6:2001:db8:1::/48 -all`
- **DKIM Record (`selector1._domainkey.example-corp.com`):** `selector1._domainkey.example-corp.com IN TXT "v=DKIM1; k=rsa; p=..."` (2048-bit RSA keypair stored in `keys/`)
- **BIND Zone Export:** `zones/example-corp.com.zone`

## 2. Phase 1 — DMARC Monitoring Mode (`p=none`)

- **Published Policy:** `v=DMARC1; p=none; adkim=r; aspf=r; pct=100; rua=mailto:dmarc-reports@example-corp.com; ruf=mailto:dmarc-forensics@example-corp.com`
- **Goal:** Validate legitimate email alignment and collect aggregate RUA telemetry (`reports/dmarc_rua_monitoring.json`) without dropping mail.

| Scenario | SPF | DKIM | DMARC | Disposition | Gateway Verdict |
|---|---|---|---|---|---|
| `legitimate_signed` | `pass` | `pass` | `pass` | `accept` | **TRUSTED** |
| `spoofed_ip_phish` | `none` | `none` | `fail` | `monitor` | **MONITOR_ONLY** |
| `tampered_body` | `fail` | `fail` | `fail` | `monitor` | **MONITOR_ONLY** |
| `unaligned_vendor` | `pass` | `pass` | `fail` | `monitor` | **MONITOR_ONLY** |

## 3. Phase 2 — DMARC Enforcement Mode (`p=reject`, strict alignment)

- **Published Policy:** `v=DMARC1; p=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc-reports@example-corp.com; ruf=mailto:dmarc-forensics@example-corp.com`
- **Goal:** Block unauthenticated, tampered, or unaligned spoofed messages after confirming legitimate traffic passes alignment.

| Scenario | SPF | DKIM | DMARC | Disposition | Gateway Verdict |
|---|---|---|---|---|---|
| `legitimate_signed` | `pass` | `pass` | `pass` | `accept` | **TRUSTED** |
| `spoofed_ip_phish` | `none` | `none` | `fail` | `reject` | **REJECT** |
| `tampered_body` | `fail` | `fail` | `fail` | `reject` | **REJECT** |
| `unaligned_vendor` | `pass` | `pass` | `fail` | `reject` | **REJECT** |
