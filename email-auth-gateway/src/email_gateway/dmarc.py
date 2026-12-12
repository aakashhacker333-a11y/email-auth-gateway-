"""RFC 7489 DMARC policy parsing, identifier alignment, evaluation, and RUA reporting."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from email_gateway.dkim_manager import DKIMResult
from email_gateway.dns_records import DNSZoneStore
from email_gateway.spf import SPFResult


@dataclass
class DMARCPolicy:
    """Parsed DMARC DNS record fields."""

    domain: str
    raw_record: str
    policy: str  # none | quarantine | reject
    subdomain_policy: str
    adkim: str  # r | s
    aspf: str   # r | s
    pct: int
    rua: Optional[str]
    ruf: Optional[str]


@dataclass
class DMARCResult:
    """Evaluated DMARC outcome, alignment details, and gateway disposition."""

    result: str           # pass | fail | none
    disposition: str      # accept | monitor | quarantine | reject
    policy_applied: Optional[str]
    header_from_domain: str
    spf_aligned: bool
    dkim_aligned: bool
    explanation: str
    dmarc_record: Optional[str]


def organizational_domain(domain: str) -> str:
    """Extract organizational domain (simplified PSL heuristic for standard domains)."""
    parts = [p for p in domain.strip().rstrip(".").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-level ccTLDs such as co.uk, com.au
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "edu"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domains_align(header_from_domain: str, auth_domain: Optional[str], mode: str = "r") -> bool:
    """Check strict ('s') or relaxed ('r') RFC 7489 identifier alignment."""
    if not auth_domain:
        return False
    h = header_from_domain.strip().rstrip(".").lower()
    a = auth_domain.strip().rstrip(".").lower()
    if mode == "s":
        return h == a
    return organizational_domain(h) == organizational_domain(a)


def parse_dmarc_record(domain: str, record: str) -> Optional[DMARCPolicy]:
    """Parse a DMARC TXT record string into a structured DMARCPolicy."""
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    if tags.get("v") != "DMARC1" or "p" not in tags:
        return None

    policy = tags["p"].lower()
    return DMARCPolicy(
        domain=domain,
        raw_record=record,
        policy=policy,
        subdomain_policy=tags.get("sp", policy).lower(),
        adkim=tags.get("adkim", "r").lower(),
        aspf=tags.get("aspf", "r").lower(),
        pct=int(tags.get("pct", "100")),
        rua=tags.get("rua"),
        ruf=tags.get("ruf"),
    )


def lookup_dmarc_policy(header_from_domain: str, dns_store: DNSZoneStore) -> Optional[DMARCPolicy]:
    """Look up DMARC TXT record at `_dmarc.<domain>`, falling back to organizational domain."""
    norm = header_from_domain.strip().rstrip(".").lower()
    candidates = [norm]
    org = organizational_domain(norm)
    if org != norm:
        candidates.append(org)

    for candidate in candidates:
        txts = dns_store.get_txt(f"_dmarc.{candidate}")
        for txt in txts:
            if txt.strip().startswith("v=DMARC1"):
                parsed = parse_dmarc_record(candidate, txt.strip())
                if parsed is not None:
                    return parsed
    return None


def evaluate_dmarc(
    header_from_domain: str,
    spf_result: SPFResult,
    dkim_result: DKIMResult,
    dns_store: DNSZoneStore,
) -> DMARCResult:
    """Evaluate DMARC pass/fail, alignment, and enforcement disposition."""
    norm_from = header_from_domain.strip().rstrip(".").lower()
    policy = lookup_dmarc_policy(norm_from, dns_store)

    if policy is None:
        return DMARCResult(
            result="none",
            disposition="accept",
            policy_applied=None,
            header_from_domain=norm_from,
            spf_aligned=False,
            dkim_aligned=False,
            explanation=f"No DMARC policy published at _dmarc.{norm_from}.",
            dmarc_record=None,
        )

    is_subdomain = norm_from != policy.domain
    effective_policy = policy.subdomain_policy if is_subdomain else policy.policy

    spf_aligned = spf_result.result == "pass" and domains_align(
        norm_from, spf_result.domain, mode=policy.aspf
    )
    dkim_aligned = dkim_result.result == "pass" and domains_align(
        norm_from, dkim_result.signing_domain, mode=policy.adkim
    )

    if spf_aligned or dkim_aligned:
        reasons = []
        if spf_aligned:
            reasons.append(f"SPF aligned ({policy.aspf})")
        if dkim_aligned:
            reasons.append(f"DKIM aligned ({policy.adkim})")
        return DMARCResult(
            result="pass",
            disposition="accept",
            policy_applied=effective_policy,
            header_from_domain=norm_from,
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            explanation=f"DMARC pass via {', '.join(reasons)}.",
            dmarc_record=policy.raw_record,
        )

    # DMARC failed: determine disposition from policy
    if effective_policy == "reject":
        disposition = "reject"
    elif effective_policy == "quarantine":
        disposition = "quarantine"
    else:
        disposition = "monitor"

    return DMARCResult(
        result="fail",
        disposition=disposition,
        policy_applied=effective_policy,
        header_from_domain=norm_from,
        spf_aligned=spf_aligned,
        dkim_aligned=dkim_aligned,
        explanation=(
            f"DMARC fail (SPF={spf_result.result}, aligned={spf_aligned}; "
            f"DKIM={dkim_result.result}, aligned={dkim_aligned}). "
            f"Applied policy p={effective_policy} -> disposition={disposition}."
        ),
        dmarc_record=policy.raw_record,
    )


def build_dmarc_rua_summary(
    domain: str,
    dmarc_record: str,
    evaluations: List[Dict[str, str]],
) -> Dict[str, object]:
    """Generate a structured DMARC Aggregate (RUA) report summary."""
    total = len(evaluations)
    passed = sum(1 for e in evaluations if e["dmarc_result"] == "pass")
    failed = total - passed
    return {
        "report_metadata": {
            "org_name": "Gateway Security Monitor",
            "policy_domain": domain,
            "published_policy": dmarc_record,
        },
        "summary": {
            "total_messages": total,
            "dmarc_pass": passed,
            "dmarc_fail": failed,
        },
        "records": evaluations,
    }
