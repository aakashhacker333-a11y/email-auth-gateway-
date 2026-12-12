"""Configuration constants and paths for the Secure Email Authentication Gateway."""

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
SRC_DIR = PACKAGE_DIR.parent
PROJECT_ROOT = SRC_DIR.parent

KEYS_DIR = PROJECT_ROOT / "keys"
ZONES_DIR = PROJECT_ROOT / "zones"
SAMPLES_DIR = PROJECT_ROOT / "samples"
REPORTS_DIR = PROJECT_ROOT / "reports"

DEFAULT_DOMAIN = "example-corp.com"
DEFAULT_SELECTOR = "selector1"
DEFAULT_AUTHORIZED_IPS = [
    "203.0.113.10/32",
    "198.51.100.0/24",
    "2001:db8:1::/48",
]
DEFAULT_RUA = f"mailto:dmarc-reports@{DEFAULT_DOMAIN}"
DEFAULT_RUF = f"mailto:dmarc-forensics@{DEFAULT_DOMAIN}"

DNS_STORE_PATH = ZONES_DIR / "dns_store.json"
ZONE_FILE_PATH = ZONES_DIR / f"{DEFAULT_DOMAIN}.zone"
