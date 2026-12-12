"""Local authoritative DNS store, BIND zone exporter, and optional dnspython resolver."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import dns.resolver

from email_gateway.config import DNS_STORE_PATH, ZONES_DIR


@dataclass
class DNSZoneStore:
    """In-memory and JSON-persisted DNS records (TXT, A, AAAA, MX) with optional public DNS fallback."""

    txt_records: Dict[str, List[str]] = field(default_factory=dict)
    a_records: Dict[str, List[str]] = field(default_factory=dict)
    aaaa_records: Dict[str, List[str]] = field(default_factory=dict)
    mx_records: Dict[str, List[str]] = field(default_factory=dict)
    use_public_dns_fallback: bool = False

    @staticmethod
    def _norm(name: str) -> str:
        return name.strip().rstrip(".").lower()

    def set_txt(self, name: str, value: str) -> None:
        self.txt_records[self._norm(name)] = [value]

    def add_txt(self, name: str, value: str) -> None:
        key = self._norm(name)
        existing = self.txt_records.setdefault(key, [])
        if value not in existing:
            existing.append(value)

    def set_a(self, name: str, ips: List[str]) -> None:
        self.a_records[self._norm(name)] = list(ips)

    def set_aaaa(self, name: str, ips: List[str]) -> None:
        self.aaaa_records[self._norm(name)] = list(ips)

    def set_mx(self, name: str, hosts: List[str]) -> None:
        self.mx_records[self._norm(name)] = [self._norm(h) for h in hosts]

    def get_txt(self, name: str) -> List[str]:
        key = self._norm(name)
        if key in self.txt_records:
            return list(self.txt_records[key])
        if self.use_public_dns_fallback:
            try:
                answers = dns.resolver.resolve(key, "TXT", lifetime=2.5)
                return [b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answers]
            except Exception:
                return []
        return []

    def get_a(self, name: str) -> List[str]:
        key = self._norm(name)
        if key in self.a_records:
            return list(self.a_records[key])
        if self.use_public_dns_fallback:
            try:
                return [rdata.address for rdata in dns.resolver.resolve(key, "A", lifetime=2.5)]
            except Exception:
                return []
        return []

    def get_aaaa(self, name: str) -> List[str]:
        key = self._norm(name)
        if key in self.aaaa_records:
            return list(self.aaaa_records[key])
        if self.use_public_dns_fallback:
            try:
                return [rdata.address for rdata in dns.resolver.resolve(key, "AAAA", lifetime=2.5)]
            except Exception:
                return []
        return []

    def get_mx(self, name: str) -> List[str]:
        key = self._norm(name)
        if key in self.mx_records:
            return list(self.mx_records[key])
        if self.use_public_dns_fallback:
            try:
                return [self._norm(str(rdata.exchange)) for rdata in dns.resolver.resolve(key, "MX", lifetime=2.5)]
            except Exception:
                return []
        return []

    def dkim_dnsfunc(self, qname: bytes, timeout: float = 5.0) -> Optional[bytes]:
        """DNS TXT lookup callback compatible with `dkimpy.verify(dnsfunc=...)`."""
        domain = qname.decode("ascii", errors="ignore").rstrip(".")
        records = self.get_txt(domain)
        if not records:
            return None
        return records[0].encode("ascii")

    def save(self, path: Path | str = DNS_STORE_PATH) -> Path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "txt_records": self.txt_records,
            "a_records": self.a_records,
            "aaaa_records": self.aaaa_records,
            "mx_records": self.mx_records,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out_path

    @classmethod
    def load(cls, path: Path | str = DNS_STORE_PATH, use_public_dns_fallback: bool = False) -> "DNSZoneStore":
        in_path = Path(path)
        if not in_path.exists():
            return cls(use_public_dns_fallback=use_public_dns_fallback)
        data = json.loads(in_path.read_text(encoding="utf-8"))
        return cls(
            txt_records=data.get("txt_records", {}),
            a_records=data.get("a_records", {}),
            aaaa_records=data.get("aaaa_records", {}),
            mx_records=data.get("mx_records", {}),
            use_public_dns_fallback=use_public_dns_fallback,
        )

    def export_bind_zone(self, domain: str, out_dir: Path | str = ZONES_DIR) -> Path:
        """Export human-readable BIND zone file with SPF, DKIM, and DMARC TXT records."""
        norm_domain = self._norm(domain)
        zone_path = Path(out_dir) / f"{norm_domain}.zone"
        zone_path.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            f"$ORIGIN {norm_domain}.",
            "$TTL 3600",
            f"@   IN  SOA ns1.{norm_domain}. hostmaster.{norm_domain}. 2026120101 7200 900 1209600 300",
            f"@   IN  NS  ns1.{norm_domain}.",
            "",
        ]

        for host, ips in sorted(self.a_records.items()):
            rel = "@" if host == norm_domain else host.removesuffix(f".{norm_domain}")
            for ip in ips:
                lines.append(f"{rel:<28} IN  A     {ip}")

        for host, hosts in sorted(self.mx_records.items()):
            rel = "@" if host == norm_domain else host.removesuffix(f".{norm_domain}")
            for idx, target in enumerate(hosts, start=1):
                lines.append(f"{rel:<28} IN  MX    {idx * 10} {target}.")

        lines.append("")
        for host, txts in sorted(self.txt_records.items()):
            if host == norm_domain:
                rel = "@"
            elif host.endswith(f".{norm_domain}"):
                rel = host.removesuffix(f".{norm_domain}")
            else:
                rel = f"{host}."
            for txt in txts:
                # Split long TXT strings (>255 chars, e.g. 2048-bit DKIM) per RFC 4408/6376
                chunks = [txt[i : i + 250] for i in range(0, len(txt), 250)]
                formatted = " ".join(f'"{c}"' for c in chunks)
                lines.append(f"{rel:<28} IN  TXT   ( {formatted} )" if len(chunks) > 1 else f"{rel:<28} IN  TXT   {formatted}")

        zone_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return zone_path


def build_spf_record(
    authorized_ips: List[str],
    include_domains: Optional[List[str]] = None,
    all_qualifier: str = "-",
) -> str:
    """Construct a valid RFC 7208 SPF TXT record string."""
    if all_qualifier not in {"+", "-", "~", "?"}:
        raise ValueError("all_qualifier must be one of '+', '-', '~', '?'")
    tokens = ["v=spf1"]
    for cidr in authorized_ips:
        prefix = "ip6:" if ":" in cidr else "ip4:"
        tokens.append(f"{prefix}{cidr}")
    for inc in include_domains or []:
        tokens.append(f"include:{inc.strip().lower()}")
    tokens.append(f"{all_qualifier}all")
    return " ".join(tokens)


def build_dmarc_record(
    policy: str = "none",
    subdomain_policy: Optional[str] = None,
    adkim: str = "r",
    aspf: str = "r",
    pct: int = 100,
    rua: Optional[str] = None,
    ruf: Optional[str] = None,
) -> str:
    """Construct a valid RFC 7489 DMARC TXT record string."""
    if policy not in {"none", "quarantine", "reject"}:
        raise ValueError("DMARC policy must be 'none', 'quarantine', or 'reject'")
    if adkim not in {"r", "s"} or aspf not in {"r", "s"}:
        raise ValueError("adkim and aspf must be 'r' (relaxed) or 's' (strict)")
    if not 0 <= pct <= 100:
        raise ValueError("pct must be between 0 and 100")

    parts = [f"v=DMARC1", f"p={policy}"]
    if subdomain_policy:
        parts.append(f"sp={subdomain_policy}")
    parts.extend([f"adkim={adkim}", f"aspf={aspf}", f"pct={pct}"])
    if rua:
        parts.append(f"rua={rua}")
    if ruf:
        parts.append(f"ruf={ruf}")
    return "; ".join(parts)
