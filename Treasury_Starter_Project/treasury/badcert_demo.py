"""Show-live helper for Milestone 1's certificate-rejection bullet:
'A certificate signed by someone other than the founder, a certificate
from another group, and a certificate with the wrong name are refused.'

Sends one deliberately-broken handshake-start message straight to the
real server and shows it refuses to reply (closes the connection).
Watch server.log at the same time -- it prints exactly which check failed.
"""
import argparse
import socket
from datetime import date, timedelta

from .certificates import create_certificate
from .config import HOST, SERVER_PORT, validate_group
from .framing import recv_json, send_json
from .identity import load_identity
from .keys import generate_p256_keypair, public_point_hex


def build_bad_certificate(case: str, real_identity) -> dict:
    expires = (date.today() + timedelta(days=30)).isoformat()
    if case == "other-signer":
        # Same GROUP, same name, same public key -- but signed by a key
        # that is NOT the founder's. verify_certificate's signature
        # check fails.
        impostor_key = generate_p256_keypair()
        cert = create_certificate(impostor_key, "M1", real_identity.certificate["public_key"], expires)
        return cert.to_dict()
    if case == "other-group":
        # A real, founder-signed certificate, with the group field
        # edited afterwards. verify_certificate rejects it on the
        # GROUP mismatch alone, before it even looks at the signature.
        cert = dict(real_identity.certificate)
        cert["group"] = "00000000-00000000-00000000"
        return cert
    if case == "wrong-name":
        # A real, founder-signed certificate, with the name field
        # edited afterwards to something that isn't one of M1..M5.
        # The server's own name-allowlist check rejects it immediately.
        cert = dict(real_identity.certificate)
        cert["name"] = "Mallory"
        return cert
    raise ValueError(f"unknown case {case!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True,
                        choices=["other-signer", "other-group", "wrong-name"])
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    args = parser.parse_args()
    validate_group()

    identity = load_identity("M1")
    bad_cert = build_bad_certificate(args.case, identity)

    ephemeral_priv = generate_p256_keypair()
    X_hex = public_point_hex(ephemeral_priv.public_key())

    sock = socket.create_connection((args.host, args.port))
    print(f"--- case: {args.case} ---")
    print("sending handshake-start with this certificate:")
    print(bad_cert)
    send_json(sock, {"cert": bad_cert, "X": X_hex})

    reply = recv_json(sock)
    if reply is None:
        print("\nserver closed the connection without replying -- REJECTED, as expected.")
        print("check server.log for the exact reason it printed.")
    else:
        print("\nUNEXPECTED: server replied:", reply)
    sock.close()


if __name__ == "__main__":
    main()