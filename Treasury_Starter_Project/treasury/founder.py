"""Founder setup entry point: founder key, certificates for server and
M1..M5. Milestone 2 will extend this with share/vault setup."""
import argparse
import json
from datetime import date, timedelta
from pathlib import Path

from .certificates import create_certificate
from .config import CERT_VALIDITY_DAYS, DATA_DIR, MEMBER_NAMES, validate_group
from .keys import (
    generate_p256_keypair, public_key_to_pem, save_private_key, save_text,
)
from .logging_utils import get_logger


def identity_names() -> list[str]:
    return ["server", *MEMBER_NAMES]


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    data_dir = Path(DATA_DIR)

    # 1. Founder's own long-term ECDSA key.
    founder_key = generate_p256_keypair()
    save_private_key(data_dir / "founder" / "private_key.pem", founder_key)
    save_text(data_dir / "founder_public.pem", public_key_to_pem(founder_key.public_key()))
    log.info("founder key created; public key shared to %s", data_dir / "founder_public.pem")

    expires = (date.today() + timedelta(days=CERT_VALIDITY_DAYS)).isoformat()

    # 2. One identity keypair + founder-signed certificate per program.
    for name in identity_names():
        identity_key = generate_p256_keypair()
        save_private_key(data_dir / name / "private_key.pem", identity_key)
        public_pem = public_key_to_pem(identity_key.public_key())
        cert = create_certificate(founder_key, name, public_pem, expires)
        save_text(data_dir / name / "certificate.json", json.dumps(cert.to_dict(), indent=2))
        log.info("issued certificate for %s (group %s), expires %s", name, cert.group, expires)

    log.info("founder setup complete: identities for %s", ", ".join(identity_names()))
    log.info("TODO (Milestone 2): Shamir-share the treasury key and build the encrypted vault")


if __name__ == "__main__":
    main()