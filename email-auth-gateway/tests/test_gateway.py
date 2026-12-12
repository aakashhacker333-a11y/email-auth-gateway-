"""Unit and integration tests for SPF, DKIM, DMARC, CLI, and Web Header Analyzer."""

from __future__ import annotations

from fastapi.testclient import TestClient

from email_gateway.analyzer import parse_raw_headers, verify_email_message
from email_gateway.dkim_manager import generate_dkim_keypair, sign_email, verify_dkim
from email_gateway.dmarc import domains_align, evaluate_dmarc, organizational_domain
from email_gateway.dns_records import DNSZoneStore, build_dmarc_record, build_spf_record
from email_gateway.gateway import build_raw_email
from email_gateway.spf import evaluate_spf
from email_gateway.web import app


def test_spf_ip4_ip6_include_and_fail():
    store = DNSZoneStore()
    store.set_txt("example-corp.com", build_spf_record(["203.0.113.10/32", "2001:db8:1::/48"], include_domains=["spf-partner.net"]))
    store.set_txt("spf-partner.net", "v=spf1 ip4:198.51.100.25/32 -all")

    assert evaluate_spf("203.0.113.10", "example-corp.com", store).result == "pass"
    assert evaluate_spf("2001:db8:1::42", "example-corp.com", store).result == "pass"
    assert evaluate_spf("198.51.100.25", "example-corp.com", store).result == "pass"
    assert evaluate_spf("192.0.2.99", "example-corp.com", store).result == "fail"


def test_dkim_sign_verify_and_tamper_detection(tmp_path):
    bundle = generate_dkim_keypair(domain="example-corp.com", selector="s1", keys_dir=tmp_path)
    store = DNSZoneStore()
    store.set_txt(bundle.dns_record_name, bundle.dns_txt_value)

    raw_msg = build_raw_email(
        from_addr="security@example-corp.com",
        to_addr="user@receiver.org",
        subject="Test DKIM",
        body="Authorized message body.",
        return_path="security@example-corp.com",
    )
    signed = sign_email(raw_msg, domain="example-corp.com", selector="s1", private_key_path=bundle.private_key_path)

    res_ok = verify_dkim(signed, store)
    assert res_ok.result == "pass"
    assert res_ok.signing_domain == "example-corp.com"

    tampered = signed.replace(b"Authorized message body.", b"Tampered message body.")
    res_bad = verify_dkim(tampered, store)
    assert res_bad.result == "fail"


def test_dmarc_alignment_and_phased_policy(tmp_path):
    bundle = generate_dkim_keypair(domain="thirdparty.net", selector="tp1", keys_dir=tmp_path)
    store = DNSZoneStore()
    store.set_txt("example-corp.com", build_spf_record(["203.0.113.10/32"]))
    store.set_txt("thirdparty.net", build_spf_record(["198.51.100.25/32"]))
    store.set_txt(bundle.dns_record_name, bundle.dns_txt_value)

    # Relaxed vs Strict alignment check
    assert organizational_domain("mail.example-corp.com") == "example-corp.com"
    assert domains_align("example-corp.com", "mail.example-corp.com", mode="r") is True
    assert domains_align("example-corp.com", "mail.example-corp.com", mode="s") is False

    # Unaligned sender: passes SPF & DKIM for thirdparty.net, but Header From is example-corp.com
    unaligned_msg = sign_email(
        build_raw_email(
            from_addr="billing@example-corp.com",
            to_addr="victim@client.org",
            subject="Invoice",
            body="Pay here",
            return_path="bounces@thirdparty.net",
            received_hop="from mailer.thirdparty.net [198.51.100.25] by mx.client.org; Mon, 01 Dec 2026 12:00:00 +0000",
        ),
        domain="thirdparty.net",
        selector="tp1",
        private_key_path=bundle.private_key_path,
    )

    # Phase 1: Monitoring mode (p=none)
    store.set_txt("_dmarc.example-corp.com", build_dmarc_record(policy="none"))
    rep_mon = verify_email_message(unaligned_msg, store)
    assert rep_mon.spf["result"] == "pass"
    assert rep_mon.dkim["result"] == "pass"
    assert rep_mon.dmarc["result"] == "fail"
    assert rep_mon.dmarc["disposition"] == "monitor"
    assert rep_mon.overall_verdict == "MONITOR_ONLY"

    # Phase 2: Enforcement mode (p=reject)
    store.set_txt("_dmarc.example-corp.com", build_dmarc_record(policy="reject", adkim="s", aspf="s"))
    rep_enf = verify_email_message(unaligned_msg, store)
    assert rep_enf.dmarc["result"] == "fail"
    assert rep_enf.dmarc["disposition"] == "reject"
    assert rep_enf.overall_verdict == "REJECT"


def test_parse_raw_headers_with_auth_results_and_warnings():
    raw_hdr = (
        "Return-Path: <bounce@attacker.biz>\r\n"
        "Authentication-Results: mx.target.com; spf=fail smtp.mailfrom=attacker.biz; dkim=none; dmarc=fail\r\n"
        "From: CEO <ceo@example-corp.com>\r\n"
        "Reply-To: urgent@lookalike.com\r\n"
        "To: finance@example-corp.com\r\n"
        "Subject: Wire Request\r\n\r\n"
        "Body\r\n"
    )
    parsed = parse_raw_headers(raw_hdr)
    assert parsed["from_domain"] == "example-corp.com"
    assert parsed["existing_auth_results"][0]["spf"] == "fail"
    assert parsed["existing_auth_results"][0]["dmarc"] == "fail"
    assert len(parsed["security_warnings"]) >= 2


def test_web_ui_and_api_endpoints():
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "healthy"

        dns_resp = client.get("/api/dns-records")
        assert dns_resp.status_code == 200
        assert "example-corp.com" in dns_resp.json()["txt_records"]

        analyze_resp = client.post(
            "/api/analyze",
            json={
                "raw_email": (
                    "From: attacker@example-corp.com\r\n"
                    "To: user@partner.com\r\n"
                    "Subject: Spoof Test\r\n\r\n"
                    "Click here\r\n"
                ),
                "client_ip": "192.0.2.99",
                "mail_from": "attacker@example-corp.com",
            },
        )
        assert analyze_resp.status_code == 200
        body = analyze_resp.json()
        assert body["spf"]["result"] == "fail"
        assert body["dmarc"]["result"] == "fail"
