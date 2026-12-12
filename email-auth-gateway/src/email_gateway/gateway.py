"""Gateway orchestration: domain initialization, sample emails, and phased DMARC rollout."""

from __future__ import annotations

import json
from dataclasses import asdict
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Dict, List

from email_gateway.analyzer import verify_email_message
from email_gateway.config import (
    DEFAULT_AUTHORIZED_IPS,
    DEFAULT_DOMAIN,
    DEFAULT_RUA,
    DEFAULT_RUF,
    DEFAULT_SELECTOR,
    KEYS_DIR,
    REPORTS_DIR,
    SAMPLES_DIR,
    ZONES_DIR,
)
from email_gateway.dkim_manager import generate_dkim_keypair, sign_email
from email_gateway.dmarc import build_dmarc_rua_summary
from email_gateway.dns_records import DNSZoneStore, build_dmarc_record, build_spf_record


def initialize_gateway(
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
    authorized_ips: List[str] = DEFAULT_AUTHORIZED_IPS,
    dmarc_policy: str = "none",
    adkim: str = "r",
    aspf: str = "r",
    keys_dir: Path | str = KEYS_DIR,
    zones_dir: Path | str = ZONES_DIR,
) -> Dict[str, Any]:
    """Configure SPF, generate 2048-bit RSA DKIM keys, publish DMARC, and export BIND zone."""
    norm_domain = domain.strip().lower()
    z_dir = Path(zones_dir)
    k_dir = Path(keys_dir)
    dns_store_path = z_dir / "dns_store.json"

    dns_store = DNSZoneStore.load(dns_store_path) if dns_store_path.exists() else DNSZoneStore()
    dns_store.set_a(f"mail.{norm_domain}", ["203.0.113.10"])
    dns_store.set_mx(norm_domain, [f"mail.{norm_domain}"])

    # 1. Configure SPF record
    spf_record = build_spf_record(authorized_ips=authorized_ips, all_qualifier="-")
    dns_store.set_txt(norm_domain, spf_record)

    # 2. Generate DKIM keypair and publish public key TXT record
    key_bundle = generate_dkim_keypair(domain=norm_domain, selector=selector, keys_dir=k_dir)
    dns_store.set_txt(key_bundle.dns_record_name, key_bundle.dns_txt_value)

    # 3. Publish DMARC policy record
    dmarc_record = build_dmarc_record(
        policy=dmarc_policy,
        adkim=adkim,
        aspf=aspf,
        pct=100,
        rua=f"mailto:dmarc-reports@{norm_domain}",
        ruf=f"mailto:dmarc-forensics@{norm_domain}",
    )
    dns_store.set_txt(f"_dmarc.{norm_domain}", dmarc_record)

    # Also register an external third-party sender domain for unaligned-sender testing
    third_party = "promo-blast.net"
    dns_store.set_txt(third_party, build_spf_record(["198.51.100.25/32"], all_qualifier="-"))
    tp_keys = generate_dkim_keypair(domain=third_party, selector="tp1", keys_dir=k_dir)
    dns_store.set_txt(tp_keys.dns_record_name, tp_keys.dns_txt_value)

    dns_store.save(dns_store_path)
    zone_path = dns_store.export_bind_zone(norm_domain, out_dir=z_dir)

    return {
        "domain": norm_domain,
        "selector": selector,
        "spf_record": spf_record,
        "dkim_record_name": key_bundle.dns_record_name,
        "dkim_private_key": str(key_bundle.private_key_path),
        "dkim_public_key": str(key_bundle.public_key_path),
        "dmarc_record": dmarc_record,
        "dns_store_path": str(dns_store_path),
        "zone_file_path": str(zone_path),
    }


def update_dmarc_policy(
    policy: str,
    domain: str = DEFAULT_DOMAIN,
    adkim: str = "s",
    aspf: str = "s",
    pct: int = 100,
    zones_dir: Path | str = ZONES_DIR,
) -> str:
    """Update DMARC policy (e.g., none -> quarantine -> reject) and re-export zone."""
    norm_domain = domain.strip().lower()
    z_dir = Path(zones_dir)
    dns_store_path = z_dir / "dns_store.json"
    dns_store = DNSZoneStore.load(dns_store_path)

    dmarc_record = build_dmarc_record(
        policy=policy,
        adkim=adkim,
        aspf=aspf,
        pct=pct,
        rua=DEFAULT_RUA if norm_domain == DEFAULT_DOMAIN else f"mailto:dmarc-reports@{norm_domain}",
        ruf=DEFAULT_RUF if norm_domain == DEFAULT_DOMAIN else f"mailto:dmarc-forensics@{norm_domain}",
    )
    dns_store.set_txt(f"_dmarc.{norm_domain}", dmarc_record)
    dns_store.save(dns_store_path)
    dns_store.export_bind_zone(norm_domain, out_dir=z_dir)
    return dmarc_record


def build_raw_email(
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    return_path: str | None = None,
    reply_to: str | None = None,
    received_hop: str | None = None,
    domain: str = DEFAULT_DOMAIN,
) -> bytes:
    """Create a well-formed RFC 5322 email message with CRLF line endings."""
    headers = []
    if return_path:
        headers.append(f"Return-Path: <{return_path}>")
    if received_hop:
        headers.append(f"Received: {received_hop}")
    headers.extend(
        [
            f"From: {from_addr}",
            f"To: {to_addr}",
            f"Subject: {subject}",
            f"Date: {formatdate(localtime=False)}",
            f"Message-ID: {make_msgid(domain=domain)}",
        ]
    )
    if reply_to:
        headers.append(f"Reply-To: {reply_to}")
    headers.append("MIME-Version: 1.0")
    headers.append("Content-Type: text/plain; charset=utf-8")

    raw = "\r\n".join(headers) + "\r\n\r\n" + body.replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n"
    return raw.encode("utf-8")


def create_test_scenarios(
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
    keys_dir: Path | str = KEYS_DIR,
    samples_dir: Path | str = SAMPLES_DIR,
) -> Dict[str, Dict[str, Any]]:
    """Build 4 representative email scenarios (legitimate + 3 attack/failure modes) and save .eml files."""
    k_dir = Path(keys_dir)
    s_dir = Path(samples_dir)
    s_dir.mkdir(parents=True, exist_ok=True)

    priv_key = k_dir / f"{selector}.private.pem"
    tp_priv_key = k_dir / "tp1.private.pem"

    # 1. Legitimate signed & aligned email from authorized IP
    legit_unsigned = build_raw_email(
        from_addr=f"Security Team <security@{domain}>",
        to_addr="employee@partner-org.com",
        subject="Quarterly Security Update",
        body="Hello team,\nPlease review the updated MFA policy attached in the portal.\nRegards,\nSecurity",
        return_path=f"bounce@{domain}",
        received_hop=f"from mail.{domain} (mail.{domain} [203.0.113.10]) by mx.receiver.org with ESMTPS; Mon, 01 Dec 2026 12:00:00 +0000",
        domain=domain,
    )
    legit_signed = sign_email(legit_unsigned, domain=domain, selector=selector, private_key_path=priv_key)

    # 2. Direct IP spoof phishing attempt (unauthorized IP, unsigned, spoofed Reply-To)
    spoof_raw = build_raw_email(
        from_addr=f"CEO Office <ceo@{domain}>",
        to_addr="finance@partner-org.com",
        subject="URGENT: Wire Transfer Approval Needed",
        body="Please process an immediate wire transfer of $45,000 today and reply to my private email.",
        return_path="attacker@evil-relay.biz",
        reply_to="ceo-urgent@lookalike-evil.com",
        received_hop="from unknown-host (evil-relay.biz [192.0.2.99]) by mx.receiver.org with ESMTP; Mon, 01 Dec 2026 12:05:00 +0000",
        domain="evil-relay.biz",
    )

    # 3. Tampered body in transit (DKIM signature breaks + unauthorized relay)
    tampered_signed = sign_email(
        build_raw_email(
            from_addr=f"Billing <billing@{domain}>",
            to_addr="client@customer.io",
            subject="Invoice #4092",
            body="Your invoice total is $1,200.00 due on Friday.",
            return_path=f"billing@{domain}",
            received_hop="from relay.hijacked.net (relay.hijacked.net [198.18.0.55]) by mx.receiver.org with ESMTP; Mon, 01 Dec 2026 12:10:00 +0000",
            domain=domain,
        ),
        domain=domain,
        selector=selector,
        private_key_path=priv_key,
    ).replace(b"$1,200.00", b"$99,200.00")

    # 4. Unaligned third-party sender (SPF & DKIM pass for promo-blast.net, but DMARC fails alignment!)
    unaligned_unsigned = build_raw_email(
        from_addr=f"Accounts Payable <billing@{domain}>",
        to_addr="vendor@supplier.net",
        subject="Updated Banking Details",
        body="Please update our remittance bank account immediately.",
        return_path="bounces@promo-blast.net",
        received_hop="from mailer.promo-blast.net (mailer.promo-blast.net [198.51.100.25]) by mx.receiver.org with ESMTPS; Mon, 01 Dec 2026 12:15:00 +0000",
        domain="promo-blast.net",
    )
    unaligned_signed = sign_email(
        unaligned_unsigned,
        domain="promo-blast.net",
        selector="tp1",
        private_key_path=tp_priv_key,
    )

    scenarios = {
        "legitimate_signed": {
            "filename": "legitimate_signed.eml",
            "description": "Authorized IP (203.0.113.10), valid DKIM signature, aligned Return-Path & From",
            "raw_bytes": legit_signed,
            "client_ip": "203.0.113.10",
            "mail_from": f"bounce@{domain}",
        },
        "spoofed_ip_phish": {
            "filename": "spoofed_ip_phish.eml",
            "description": "Unauthorized IP (192.0.2.99), no DKIM signature, spoofed Return-Path & Reply-To",
            "raw_bytes": spoof_raw,
            "client_ip": "192.0.2.99",
            "mail_from": "attacker@evil-relay.biz",
        },
        "tampered_body": {
            "filename": "tampered_body.eml",
            "description": "Message body altered in transit ($1,200 -> $99,200) breaking DKIM signature + untrusted relay",
            "raw_bytes": tampered_signed,
            "client_ip": "198.18.0.55",
            "mail_from": f"billing@{domain}",
        },
        "unaligned_vendor": {
            "filename": "unaligned_vendor.eml",
            "description": "Valid SPF & DKIM for promo-blast.net, but fails DMARC alignment against example-corp.com",
            "raw_bytes": unaligned_signed,
            "client_ip": "198.51.100.25",
            "mail_from": "bounces@promo-blast.net",
        },
    }

    for item in scenarios.values():
        (s_dir / item["filename"]).write_bytes(item["raw_bytes"])

    return scenarios


def run_phased_rollout_demo(
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
) -> Dict[str, Any]:
    """Execute Phase 1 (DMARC p=none monitoring) -> validation -> Phase 2 (p=reject enforcement)."""
    init_info = initialize_gateway(
        domain=domain,
        selector=selector,
        dmarc_policy="none",
        adkim="r",
        aspf="r",
    )
    scenarios = create_test_scenarios(domain=domain, selector=selector)
    dns_store = DNSZoneStore.load(ZONES_DIR / "dns_store.json")

    phase1_results = []
    rua_records = []
    for name, sc in scenarios.items():
        rep = verify_email_message(
            sc["raw_bytes"],
            dns_store=dns_store,
            client_ip=sc["client_ip"],
            mail_from=sc["mail_from"],
        )
        phase1_results.append({"scenario": name, "report": asdict(rep)})
        rua_records.append(
            {
                "scenario": name,
                "source_ip": sc["client_ip"],
                "header_from": rep.header_from_domain,
                "spf_result": rep.spf["result"],
                "spf_aligned": str(rep.dmarc["spf_aligned"]),
                "dkim_result": rep.dkim["result"],
                "dkim_aligned": str(rep.dmarc["dkim_aligned"]),
                "dmarc_result": rep.dmarc["result"],
                "disposition": rep.dmarc["disposition"],
            }
        )

    rua_report = build_dmarc_rua_summary(domain, init_info["dmarc_record"], rua_records)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "dmarc_rua_monitoring.json").write_text(
        json.dumps(rua_report, indent=2),
        encoding="utf-8",
    )

    # Phase 2: Enforce strict DMARC p=reject after validating alignment
    enforced_dmarc_record = update_dmarc_policy(
        policy="reject",
        domain=domain,
        adkim="s",
        aspf="s",
        pct=100,
    )
    dns_store_enforced = DNSZoneStore.load(ZONES_DIR / "dns_store.json")

    phase2_results = []
    for name, sc in scenarios.items():
        rep = verify_email_message(
            sc["raw_bytes"],
            dns_store=dns_store_enforced,
            client_ip=sc["client_ip"],
            mail_from=sc["mail_from"],
        )
        phase2_results.append({"scenario": name, "report": asdict(rep)})

    # Save audit markdown report
    p1_rows = "\n".join(
        f"| `{r['scenario']}` | `{r['report']['spf']['result']}` | `{r['report']['dkim']['result']}` | "
        f"`{r['report']['dmarc']['result']}` | `{r['report']['dmarc']['disposition']}` | **{r['report']['overall_verdict']}** |"
        for r in phase1_results
    )
    p2_rows = "\n".join(
        f"| `{r['scenario']}` | `{r['report']['spf']['result']}` | `{r['report']['dkim']['result']}` | "
        f"`{r['report']['dmarc']['result']}` | `{r['report']['dmarc']['disposition']}` | **{r['report']['overall_verdict']}** |"
        for r in phase2_results
    )

    report_md = f"""# Secure Email Authentication Gateway Verification Report

## 1. Configured DNS Records (`{domain}`)

- **SPF Record (`{domain}`):** `{init_info['spf_record']}`
- **DKIM Record (`{init_info['dkim_record_name']}`):** `{init_info['dkim_record_name']} IN TXT "{init_info['spf_record'][:0]}v=DKIM1; k=rsa; p=..."` (2048-bit RSA keypair stored in `keys/`)
- **BIND Zone Export:** `zones/{domain}.zone`

## 2. Phase 1 — DMARC Monitoring Mode (`p=none`)

- **Published Policy:** `{init_info['dmarc_record']}`
- **Goal:** Validate legitimate email alignment and collect aggregate RUA telemetry (`reports/dmarc_rua_monitoring.json`) without dropping mail.

| Scenario | SPF | DKIM | DMARC | Disposition | Gateway Verdict |
|---|---|---|---|---|---|
{p1_rows}

## 3. Phase 2 — DMARC Enforcement Mode (`p=reject`, strict alignment)

- **Published Policy:** `{enforced_dmarc_record}`
- **Goal:** Block unauthenticated, tampered, or unaligned spoofed messages after confirming legitimate traffic passes alignment.

| Scenario | SPF | DKIM | DMARC | Disposition | Gateway Verdict |
|---|---|---|---|---|---|
{p2_rows}
"""
    (REPORTS_DIR / "gateway_verification_report.md").write_text(report_md, encoding="utf-8")

    return {
        "init_info": init_info,
        "enforced_dmarc_record": enforced_dmarc_record,
        "phase1_results": phase1_results,
        "phase2_results": phase2_results,
        "rua_report": rua_report,
    }
