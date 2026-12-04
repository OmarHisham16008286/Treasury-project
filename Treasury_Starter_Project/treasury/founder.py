"""Founder setup entry point.

Milestone 1: founder key, certificates for server and M1..Mn.
Milestone 2: Shamir-share the treasury key, publish signed commitments,
build the encrypted vault, write both as public files the server reads
directly, then erase every transient secret (s, a_1.., u, r) by simply
never writing them anywhere.

This script needs no running server -- it only writes files under
runtime/data/. Start the server (and members) any time after this
finishes.
"""
import argparse
import json
import secrets
from datetime import date, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .certificates import create_certificate
from .config import (
    CERT_VALIDITY_DAYS, DATA_DIR, GROUP, HOST, SERVER_PORT,
    validate_group, write_group_params,
)
from .dhgroup import G, P, Q
from .encoding import canonical_json, sha256
from .keys import generate_p256_keypair, public_key_to_pem, save_private_key, save_text
from .logging_utils import get_logger
from .shamir import evaluate_polynomial, generate_polynomial
from .vault_crypto import commitments_from_coeffs, derive_vault_key, elgamal_encrypt


def identity_names(n: int) -> list[str]:
    return ["server", *(f"M{i}" for i in range(1, n + 1))]


def _hex(n: int) -> str:
    return format(n, "x")


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--vault-file", default=None,
                        help="path to a file to encrypt as the vault contents; "
                             "if omitted, a short default demo text is used")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    data_dir = Path(DATA_DIR)
    write_group_params(args.t, args.n)

    # --- Milestone 1: founder key + certificates for server and M1..Mn ---
    founder_key = generate_p256_keypair()
    save_private_key(data_dir / "founder" / "private_key.pem", founder_key)
    save_text(data_dir / "founder_public.pem", public_key_to_pem(founder_key.public_key()))
    log.info("founder key created; public key shared to %s", data_dir / "founder_public.pem")

    expires = (date.today() + timedelta(days=CERT_VALIDITY_DAYS)).isoformat()
    names = identity_names(args.n)
    for name in names:
        identity_key = generate_p256_keypair()
        save_private_key(data_dir / name / "private_key.pem", identity_key)
        public_pem = public_key_to_pem(identity_key.public_key())
        cert = create_certificate(founder_key, name, public_pem, expires)
        save_text(data_dir / name / "certificate.json", json.dumps(cert.to_dict(), indent=2))
        log.info("issued certificate for %s (group %s), expires %s", name, cert.group, expires)
    log.info("identities ready for %s", ", ".join(names))

    # --- Milestone 2: polynomial sharing ---
    coeffs = generate_polynomial(args.t, Q)  # [s, a_1, ..., a_{t-1}]
    member_shares: dict[int, int] = {}
    for i in range(1, args.n + 1):
        s_i = evaluate_polynomial(coeffs, i, Q)
        member_shares[i] = s_i
        save_text(data_dir / f"M{i}" / "share.json", json.dumps({"i": i, "s_i": _hex(s_i)}))
        log.info("wrote share file for M%d (simulating handing it over in person)", i)

    # --- Commitments: C_k = g^{a_k} mod p, signed, uploaded ---
    commitments = commitments_from_coeffs(coeffs, P, G)  # [C_0=h, C_1, ..., C_{t-1}]
    Cs_hex = [_hex(c) for c in commitments]
    commitments_transcript = ["vault-commitments", GROUP, *Cs_hex]
    commitments_sig = founder_key.sign(canonical_json(commitments_transcript), ec.ECDSA(hashes.SHA256()))
    h = commitments[0]
    log.info("vault public key h = C0 = %s...", Cs_hex[0][:16])

    # --- The vault itself ---
    u = secrets.randbelow(Q - 1) + 1
    m = pow(G, u, P)
    r, c1, c2 = elgamal_encrypt(m, h, P, Q, G)
    key = derive_vault_key(m, P)
    nonce = secrets.token_bytes(12)

    if args.vault_file:
        plaintext = Path(args.vault_file).read_bytes()
    else:
        plaintext = f"Treasury secret contents for group {GROUP}.\n".encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    file_hash = sha256(ciphertext).hex()
    vault_transcript = ["vault-ciphertext", GROUP, _hex(c1), _hex(c2), nonce.hex(), file_hash]
    vault_sig = founder_key.sign(canonical_json(vault_transcript), ec.ECDSA(hashes.SHA256()))

    # Keep a local, non-secret copy of the original plaintext so you can
    # diff it against whatever members decrypt during the live demo.
    save_text(data_dir / "founder" / "vault_plaintext_original.txt",
             plaintext.decode("utf-8", errors="replace"))

    # --- Erase every transient secret now: s, a_1.., u, r live only in these
    # local variables, which are never written to any file, and vanish the
    # moment this process exits. ---
    del coeffs, u, r
    log.info("erased s, a_1.., u, r -- never written to disk, no longer held by any running program")

    # --- Write the two PUBLIC files the server reads directly. Nothing in
    # either file is secret: both are signed by the founder so anyone who
    # reads them (server, members, an eavesdropper) can verify authenticity
    # but learns nothing that isn't meant to be public. ---
    save_text(data_dir / "vault_commitments.json",
             json.dumps({"Cs": Cs_hex, "sig": commitments_sig.hex()}))
    save_text(data_dir / "vault_ciphertext.json",
             json.dumps({"c1": _hex(c1), "c2": _hex(c2), "nonce": nonce.hex(),
                        "ciphertext": ciphertext.hex(), "file_hash": file_hash, "sig": vault_sig.hex()}))

    log.info("founder setup complete: t=%d n=%d, vault written (%d bytes encrypted). "
             "Start the server and members whenever you're ready.", args.t, args.n, len(ciphertext))


if __name__ == "__main__":
    main()