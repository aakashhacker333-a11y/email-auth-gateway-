"""RFC 7208 Sender Policy Framework (SPF) evaluator."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import List, Optional

from email_gateway.dns_records import DNSZoneStore

_QUALIFIER_MAP = {
    "+": "pass",
    "-": "fail",
    "~": "softfail",
    "?": "neutral",
}

MAX_DNS_LOOKUPS = 10


@dataclass
class SPFResult:
    """Result of evaluating an SPF policy for a sending IP and MAIL FROM domain."""

    result: str  # pass | fail | softfail | neutral | none | permerror
    domain: str
    client_ip: str
    matched_mechanism: Optional[str]
    explanation: str
    spf_record: Optional[str]
    lookups_used: int


def _ip_matches_network(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return ip_obj.version == net.version and ip_obj in net
    except ValueError:
        return False


def _extract_spf_record(txt_records: List[str]) -> Optional[str]:
    spf_recs = [r.strip() for r in txt_records if r.strip().lower().startswith("v=spf1")]
    if not spf_recs:
        return None
    if len(spf_recs) > 1:
        raise ValueError("Multiple SPF records found (RFC 7208 PermError)")
    return spf_recs[0]


def evaluate_spf(
    client_ip: str,
    domain: str,
    dns_store: DNSZoneStore,
    _lookup_state: Optional[dict] = None,
) -> SPFResult:
    """Evaluate RFC 7208 SPF policy for `client_ip` sending on behalf of `domain`."""
    state = _lookup_state if _lookup_state is not None else {"lookups": 0}
    norm_domain = domain.strip().rstrip(".").lower()

    try:
        ip_obj = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return SPFResult(
            result="permerror",
            domain=norm_domain,
            client_ip=client_ip,
            matched_mechanism=None,
            explanation=f"Invalid client IP address: {client_ip}",
            spf_record=None,
            lookups_used=state["lookups"],
        )

    try:
        spf_record = _extract_spf_record(dns_store.get_txt(norm_domain))
    except ValueError as exc:
        return SPFResult(
            result="permerror",
            domain=norm_domain,
            client_ip=client_ip,
            matched_mechanism=None,
            explanation=str(exc),
            spf_record=None,
            lookups_used=state["lookups"],
        )

    if spf_record is None:
        return SPFResult(
            result="none",
            domain=norm_domain,
            client_ip=client_ip,
            matched_mechanism=None,
            explanation=f"No SPF TXT record published for {norm_domain}",
            spf_record=None,
            lookups_used=state["lookups"],
        )

    terms = spf_record.split()[1:]  # skip v=spf1
    redirect_domain: Optional[str] = None

    for term in terms:
        if "=" in term and not term.startswith(("ip4:", "ip6:", "a:", "mx:", "include:")):
            key, val = term.split("=", 1)
            if key.lower() == "redirect":
                redirect_domain = val.strip().lower()
            continue

        qualifier = "+"
        mech = term
        if term[0] in _QUALIFIER_MAP:
            qualifier = term[0]
            mech = term[1:]

        mech_lower = mech.lower()
        target_result = _QUALIFIER_MAP[qualifier]

        if mech_lower == "all":
            return SPFResult(
                result=target_result,
                domain=norm_domain,
                client_ip=client_ip,
                matched_mechanism=term,
                explanation=f"Matched default '{term}' mechanism in {norm_domain}",
                spf_record=spf_record,
                lookups_used=state["lookups"],
            )

        if mech_lower.startswith("ip4:") or mech_lower.startswith("ip6:"):
            cidr = mech.split(":", 1)[1]
            if _ip_matches_network(ip_obj, cidr):
                return SPFResult(
                    result=target_result,
                    domain=norm_domain,
                    client_ip=client_ip,
                    matched_mechanism=term,
                    explanation=f"Client IP {client_ip} matched authorized range {cidr}",
                    spf_record=spf_record,
                    lookups_used=state["lookups"],
                )
            continue

        if mech_lower == "a" or mech_lower.startswith("a:"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return SPFResult("permerror", norm_domain, client_ip, term, "Exceeded 10 DNS lookup limit", spf_record, state["lookups"])
            target_host = mech.split(":", 1)[1] if ":" in mech else norm_domain
            ips = dns_store.get_a(target_host) + dns_store.get_aaaa(target_host)
            if any(_ip_matches_network(ip_obj, ip) for ip in ips):
                return SPFResult(
                    result=target_result,
                    domain=norm_domain,
                    client_ip=client_ip,
                    matched_mechanism=term,
                    explanation=f"Client IP {client_ip} matched A/AAAA record of {target_host}",
                    spf_record=spf_record,
                    lookups_used=state["lookups"],
                )
            continue

        if mech_lower == "mx" or mech_lower.startswith("mx:"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return SPFResult("permerror", norm_domain, client_ip, term, "Exceeded 10 DNS lookup limit", spf_record, state["lookups"])
            target_host = mech.split(":", 1)[1] if ":" in mech else norm_domain
            for mx_host in dns_store.get_mx(target_host):
                mx_ips = dns_store.get_a(mx_host) + dns_store.get_aaaa(mx_host)
                if any(_ip_matches_network(ip_obj, ip) for ip in mx_ips):
                    return SPFResult(
                        result=target_result,
                        domain=norm_domain,
                        client_ip=client_ip,
                        matched_mechanism=term,
                        explanation=f"Client IP {client_ip} matched MX host {mx_host}",
                        spf_record=spf_record,
                        lookups_used=state["lookups"],
                    )
            continue

        if mech_lower.startswith("include:"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return SPFResult("permerror", norm_domain, client_ip, term, "Exceeded 10 DNS lookup limit", spf_record, state["lookups"])
            inc_domain = mech.split(":", 1)[1]
            sub_res = evaluate_spf(client_ip, inc_domain, dns_store, _lookup_state=state)
            if sub_res.result == "pass":
                return SPFResult(
                    result=target_result,
                    domain=norm_domain,
                    client_ip=client_ip,
                    matched_mechanism=term,
                    explanation=f"Matched included policy {inc_domain} ({sub_res.matched_mechanism})",
                    spf_record=spf_record,
                    lookups_used=state["lookups"],
                )
            if sub_res.result == "permerror":
                return SPFResult("permerror", norm_domain, client_ip, term, sub_res.explanation, spf_record, state["lookups"])
            continue

    if redirect_domain:
        state["lookups"] += 1
        if state["lookups"] > MAX_DNS_LOOKUPS:
            return SPFResult("permerror", norm_domain, client_ip, f"redirect={redirect_domain}", "Exceeded 10 DNS lookup limit", spf_record, state["lookups"])
        return evaluate_spf(client_ip, redirect_domain, dns_store, _lookup_state=state)

    return SPFResult(
        result="neutral",
        domain=norm_domain,
        client_ip=client_ip,
        matched_mechanism=None,
        explanation=f"No mechanism matched in {norm_domain}; defaulting to neutral",
        spf_record=spf_record,
        lookups_used=state["lookups"],
    )
