"""RSA DKIM key generation, DNS TXT record formatting, email signing, and verification."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Dict, Optional

import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from email_gateway.config import DEFAULT_DOMAIN, DEFAULT_SELECTOR, KEYS_DIR
from email_gateway.dns_records import DNSZoneStore


@dataclass
class DKIMKeyBundle:
    """Generated DKIM keypair paths and DNS TXT record details."""

    domain: str
    selector: str
    dns_record_name: str
    dns_txt_value: str
    private_key_path: Path
    public_key_path: Path


@dataclass
class DKIMResult:
    """Result of verifying DKIM-Signature on an email message."""

    result: str  # pass | fail | none | permerror
    signing_domain: Optional[str]
    selector: Optional[str]
    algorithm: Optional[str]
    explanation: str


def _normalize_crlf(raw_bytes: bytes) -> bytes:
    """Convert LF line endings to RFC 5322 CRLF without doubling existing CRLF."""
    return raw_bytes.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def generate_dkim_keypair(
    domain: str = DEFAULT_DOMAIN,
    selector: str = DEFAULT_SELECTOR,
    keys_dir: Path | str = KEYS_DIR,
    key_size: int = 2048,
) -> DKIMKeyBundle:
    """Generate an RSA DKIM keypair and format the corresponding DNS TXT record."""
    out_dir = Path(keys_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path = out_dir / f"{selector}.private.pem"
    pub_path = out_dir / f"{selector}.public.pem"
    priv_path.write_bytes(private_pem)
    pub_path.write_bytes(public_pem)

    pub_b64 = base64.b64encode(public_der).decode("ascii")
    norm_domain = domain.strip().rstrip(".").lower()
    dns_name = f"{selector}._domainkey.{norm_domain}"
    dns_txt = f"v=DKIM1; k=rsa; p={pub_b64}"

    return DKIMKeyBundle(
        domain=norm_domain,
        selector=selector,
        dns_record_name=dns_name,
        dns_txt_value=dns_txt,
        private_key_path=priv_path,
        public_key_path=pub_path,
    )


def parse_dkim_signature_tags(header_value: str) -> Dict[str, str]:
    """Parse semicolon-delimited tag=value pairs from a DKIM-Signature header."""
    tags: Dict[str, str] = {}
    collapsed = re.sub(r"\s+", " ", header_value).strip()
    for part in collapsed.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip()] = v.strip()
    return tags


def sign_email(
    raw_email: bytes | str,
    domain: str,
    selector: str,
    private_key_path: Path | str,
) -> bytes:
    """Sign an outgoing RFC 5322 email with DKIM (rsa-sha256, relaxed/relaxed)."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    msg_crlf = _normalize_crlf(raw_bytes)
    priv_pem = Path(private_key_path).read_bytes()

    sig_header = dkim.sign(
        message=msg_crlf,
        selector=selector.encode("ascii"),
        domain=domain.strip().lower().encode("ascii"),
        privkey=priv_pem,
        canonicalize=(b"relaxed", b"relaxed"),
        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"],
    )
    return sig_header + msg_crlf


def verify_dkim(raw_email: bytes | str, dns_store: DNSZoneStore) -> DKIMResult:
    """Verify the DKIM-Signature of an email against the DNS store."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    msg_crlf = _normalize_crlf(raw_bytes)

    parsed = BytesParser(policy=policy.default).parsebytes(msg_crlf)
    dkim_headers = parsed.get_all("DKIM-Signature")
    if not dkim_headers:
        return DKIMResult(
            result="none",
            signing_domain=None,
            selector=None,
            algorithm=None,
            explanation="No DKIM-Signature header present on message.",
        )

    tags = parse_dkim_signature_tags(str(dkim_headers[0]))
    signing_domain = tags.get("d")
    selector = tags.get("s")
    algorithm = tags.get("a")

    try:
        verified = bool(dkim.verify(msg_crlf, dnsfunc=dns_store.dkim_dnsfunc))
    except Exception as exc:
        return DKIMResult(
            result="permerror",
            signing_domain=signing_domain,
            selector=selector,
            algorithm=algorithm,
            explanation=f"DKIM verification error: {exc}",
        )

    if verified:
        return DKIMResult(
            result="pass",
            signing_domain=signing_domain,
            selector=selector,
            algorithm=algorithm,
            explanation=f"Cryptographic DKIM signature valid for d={signing_domain}, s={selector}.",
        )

    return DKIMResult(
        result="fail",
        signing_domain=signing_domain,
        selector=selector,
        algorithm=algorithm,
        explanation=(
            f"DKIM signature verification failed for d={signing_domain}, s={selector} "
            "(body or signed headers modified, or public key mismatch)."
        ),
    )
