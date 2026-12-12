"""Email header parser, Authentication-Results extractor, and gateway verification engine."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from typing import Any, Dict, List, Optional

from email_gateway.dkim_manager import parse_dkim_signature_tags, verify_dkim
from email_gateway.dmarc import evaluate_dmarc, organizational_domain
from email_gateway.dns_records import DNSZoneStore
from email_gateway.spf import evaluate_spf


@dataclass
class GatewayVerificationReport:
    """Complete SPF, DKIM, DMARC, and header forensic analysis report."""

    header_from: str
    header_from_domain: str
    return_path: Optional[str]
    return_path_domain: Optional[str]
    reply_to: Optional[str]
    subject: str
    client_ip: Optional[str]
    spf: Dict[str, Any]
    dkim: Dict[str, Any]
    dmarc: Dict[str, Any]
    parsed_headers: Dict[str, Any]
    existing_auth_results: List[Dict[str, str]]
    security_warnings: List[str]
    overall_verdict: str  # TRUSTED | MONITOR_ONLY | QUARANTINE | REJECT
    authentication_results_header: str


def _extract_domain(addr: Optional[str]) -> Optional[str]:
    if not addr:
        return None
    _, email_addr = parseaddr(addr)
    if "@" not in email_addr:
        return None
    return email_addr.split("@", 1)[1].strip().rstrip(">").lower()


def _extract_ip_from_received(received_headers: List[str]) -> Optional[str]:
    """Extract the earliest/most-recent external IP from Received headers."""
    ip_pattern = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\]")
    for hdr in received_headers:
        match = ip_pattern.search(hdr)
        if match:
            return match.group(1)
    return None


def parse_authentication_results_header(header_val: str) -> Dict[str, str]:
    """Parse an RFC 8601 Authentication-Results header into structured protocol outcomes."""
    parsed: Dict[str, str] = {"raw": re.sub(r"\s+", " ", header_val).strip()}
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{proto}=([a-zA-Z]+)", header_val, flags=re.IGNORECASE)
        if m:
            parsed[proto] = m.group(1).lower()
    return parsed


def parse_raw_headers(raw_email: bytes | str) -> Dict[str, Any]:
    """Parse raw RFC 5322 email headers without running external verification."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_hdr = str(msg.get("From", ""))
    return_path_hdr = msg.get("Return-Path")
    reply_to_hdr = msg.get("Reply-To")
    received_headers = [str(r) for r in msg.get_all("Received", [])]
    dkim_headers = [parse_dkim_signature_tags(str(h)) for h in msg.get_all("DKIM-Signature", [])]
    auth_results = [
        parse_authentication_results_header(str(h))
        for h in msg.get_all("Authentication-Results", [])
    ]

    from_domain = _extract_domain(from_hdr) or ""
    return_path_domain = _extract_domain(str(return_path_hdr)) if return_path_hdr else None
    reply_to_domain = _extract_domain(str(reply_to_hdr)) if reply_to_hdr else None

    warnings: List[str] = []
    if len(msg.get_all("From", [])) > 1:
        warnings.append("Multiple 'From' headers detected (RFC 5322 spoofing risk).")
    if reply_to_domain and from_domain and organizational_domain(reply_to_domain) != organizational_domain(from_domain):
        warnings.append(
            f"Reply-To domain '{reply_to_domain}' differs from Header From domain '{from_domain}'."
        )
    if return_path_domain and from_domain and organizational_domain(return_path_domain) != organizational_domain(from_domain):
        warnings.append(
            f"Return-Path domain '{return_path_domain}' is not organizationally aligned with '{from_domain}'."
        )
    if not msg.get("Message-ID"):
        warnings.append("Missing Message-ID header.")

    return {
        "from": from_hdr,
        "from_domain": from_domain,
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "message_id": msg.get("Message-ID"),
        "return_path": str(return_path_hdr) if return_path_hdr else None,
        "return_path_domain": return_path_domain,
        "reply_to": str(reply_to_hdr) if reply_to_hdr else None,
        "reply_to_domain": reply_to_domain,
        "received_hops": received_headers,
        "received_spf": [str(h) for h in msg.get_all("Received-SPF", [])],
        "dkim_signatures": dkim_headers,
        "existing_auth_results": auth_results,
        "inferred_client_ip": _extract_ip_from_received(received_headers),
        "security_warnings": warnings,
    }


def verify_email_message(
    raw_email: bytes | str,
    dns_store: DNSZoneStore,
    client_ip: Optional[str] = None,
    mail_from: Optional[str] = None,
    gateway_host: str = "gateway.example-corp.com",
) -> GatewayVerificationReport:
    """Run full SPF, DKIM, and DMARC verification plus header forensics."""
    parsed = parse_raw_headers(raw_email)

    from_domain = parsed["from_domain"]
    effective_ip = client_ip or parsed["inferred_client_ip"]
    effective_mail_from_domain = _extract_domain(mail_from) or parsed["return_path_domain"] or from_domain

    if effective_ip and effective_mail_from_domain:
        spf_res = evaluate_spf(effective_ip, effective_mail_from_domain, dns_store)
    else:
        from email_gateway.spf import SPFResult

        spf_res = SPFResult(
            result="none",
            domain=effective_mail_from_domain or "",
            client_ip=effective_ip or "unknown",
            matched_mechanism=None,
            explanation="No sending IP found in parameters or Received headers to evaluate SPF.",
            spf_record=None,
            lookups_used=0,
        )

    dkim_res = verify_dkim(raw_email, dns_store)
    dmarc_res = evaluate_dmarc(from_domain, spf_res, dkim_res, dns_store)

    warnings = list(parsed["security_warnings"])
    if spf_res.result in {"fail", "softfail"}:
        warnings.append(f"SPF {spf_res.result}: {spf_res.explanation}")
    if dkim_res.result in {"fail", "permerror"}:
        warnings.append(f"DKIM {dkim_res.result}: {dkim_res.explanation}")
    if dmarc_res.result == "fail":
        warnings.append(f"DMARC fail: {dmarc_res.explanation}")

    if dmarc_res.result == "pass":
        verdict = "TRUSTED"
    elif dmarc_res.disposition == "reject":
        verdict = "REJECT"
    elif dmarc_res.disposition == "quarantine":
        verdict = "QUARANTINE"
    else:
        verdict = "MONITOR_ONLY"

    auth_header = (
        f"Authentication-Results: {gateway_host}; "
        f"spf={spf_res.result} smtp.mailfrom={effective_mail_from_domain}; "
        f"dkim={dkim_res.result} header.d={dkim_res.signing_domain or 'none'}; "
        f"dmarc={dmarc_res.result} (p={dmarc_res.policy_applied or 'none'} dis={dmarc_res.disposition}) "
        f"header.from={from_domain}"
    )

    return GatewayVerificationReport(
        header_from=parsed["from"],
        header_from_domain=from_domain,
        return_path=parsed["return_path"],
        return_path_domain=parsed["return_path_domain"],
        reply_to=parsed["reply_to"],
        subject=parsed["subject"],
        client_ip=effective_ip,
        spf=asdict(spf_res),
        dkim=asdict(dkim_res),
        dmarc=asdict(dmarc_res),
        parsed_headers=parsed,
        existing_auth_results=parsed["existing_auth_results"],
        security_warnings=warnings,
        overall_verdict=verdict,
        authentication_results_header=auth_header,
    )
