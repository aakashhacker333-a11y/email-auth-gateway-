"""Command-line interface for configuring and verifying the Email Authentication Gateway."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from email_gateway.analyzer import parse_raw_headers, verify_email_message
from email_gateway.config import DEFAULT_AUTHORIZED_IPS, DEFAULT_DOMAIN, DEFAULT_SELECTOR, KEYS_DIR, ZONES_DIR
from email_gateway.dkim_manager import sign_email
from email_gateway.dns_records import DNSZoneStore
from email_gateway.gateway import initialize_gateway, run_phased_rollout_demo, update_dmarc_policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="email-auth-gateway",
        description="SPF, DKIM, and DMARC Authentication Gateway & Header Analyzer CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init-domain
    p_init = sub.add_parser("init-domain", help="Configure SPF, generate DKIM keys, and publish DMARC")
    p_init.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_init.add_argument("--selector", default=DEFAULT_SELECTOR)
    p_init.add_argument("--ips", nargs="+", default=DEFAULT_AUTHORIZED_IPS)
    p_init.add_argument("--dmarc-policy", choices=["none", "quarantine", "reject"], default="none")

    # set-dmarc
    p_dmarc = sub.add_parser("set-dmarc", help="Update DMARC policy (none -> quarantine -> reject)")
    p_dmarc.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_dmarc.add_argument("--policy", choices=["none", "quarantine", "reject"], required=True)
    p_dmarc.add_argument("--adkim", choices=["r", "s"], default="s")
    p_dmarc.add_argument("--aspf", choices=["r", "s"], default="s")

    # sign-email
    p_sign = sub.add_parser("sign-email", help="Sign an outgoing .eml file with DKIM")
    p_sign.add_argument("--input", required=True, help="Path to unsigned .eml file")
    p_sign.add_argument("--output", required=True, help="Path to write signed .eml file")
    p_sign.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_sign.add_argument("--selector", default=DEFAULT_SELECTOR)

    # verify-email
    p_verify = sub.add_parser("verify-email", help="Verify SPF, DKIM, and DMARC on a raw .eml file")
    p_verify.add_argument("--input", required=True, help="Path to raw .eml file or headers")
    p_verify.add_argument("--client-ip", default=None, help="Override sending client IP")
    p_verify.add_argument("--mail-from", default=None, help="Override SMTP MAIL FROM address")
    p_verify.add_argument("--public-dns", action="store_true", help="Fallback to public DNS via dnspython")

    # analyze-header
    p_hdr = sub.add_parser("analyze-header", help="Parse raw email headers and Authentication-Results")
    p_hdr.add_argument("--input", required=True, help="Path to raw email or header text file")

    # rollout-demo
    p_demo = sub.add_parser("rollout-demo", help="Run phased DMARC monitoring -> reject enforcement demo")
    p_demo.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_demo.add_argument("--selector", default=DEFAULT_SELECTOR)

    args = parser.parse_args(argv)

    if args.command == "init-domain":
        info = initialize_gateway(
            domain=args.domain,
            selector=args.selector,
            authorized_ips=args.ips,
            dmarc_policy=args.dmarc_policy,
        )
        print(json.dumps(info, indent=2))
        return 0

    if args.command == "set-dmarc":
        rec = update_dmarc_policy(
            policy=args.policy,
            domain=args.domain,
            adkim=args.adkim,
            aspf=args.aspf,
        )
        print(json.dumps({"domain": args.domain, "dmarc_record": rec}, indent=2))
        return 0

    if args.command == "sign-email":
        raw = Path(args.input).read_bytes()
        priv_key = KEYS_DIR / f"{args.selector}.private.pem"
        signed = sign_email(raw, domain=args.domain, selector=args.selector, private_key_path=priv_key)
        Path(args.output).write_bytes(signed)
        print(f"Signed email written to {args.output}")
        return 0

    if args.command == "verify-email":
        raw = Path(args.input).read_bytes()
        dns_store = DNSZoneStore.load(
            ZONES_DIR / "dns_store.json",
            use_public_dns_fallback=args.public_dns,
        )
        report = verify_email_message(
            raw,
            dns_store=dns_store,
            client_ip=args.client_ip,
            mail_from=args.mail_from,
        )
        print(json.dumps(asdict(report), indent=2))
        return 0

    if args.command == "analyze-header":
        raw = Path(args.input).read_bytes()
        parsed = parse_raw_headers(raw)
        print(json.dumps(parsed, indent=2))
        return 0

    if args.command == "rollout-demo":
        summary = run_phased_rollout_demo(domain=args.domain, selector=args.selector)
        compact = {
            "domain": args.domain,
            "phase1_policy": summary["init_info"]["dmarc_record"],
            "phase1_verdicts": {
                r["scenario"]: r["report"]["overall_verdict"] for r in summary["phase1_results"]
            },
            "phase2_policy": summary["enforced_dmarc_record"],
            "phase2_verdicts": {
                r["scenario"]: r["report"]["overall_verdict"] for r in summary["phase2_results"]
            },
        }
        print(json.dumps(compact, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
