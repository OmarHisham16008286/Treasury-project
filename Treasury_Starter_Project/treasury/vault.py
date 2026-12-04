"""Milestone 2 member-facing CLI: verify your share against the founder's
commitments, trigger an opening round, and submit your decryption share.

    python -m treasury.vault check-share --name M1
    python -m treasury.vault open-request --name M1
    python -m treasury.vault submit-share --name M1 [--cheat]
    python -m treasury.vault get-result --name M1
"""
import argparse
import base64
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import DATA_DIR, GROUP, HOST, SERVER_PORT, validate_group
from .dhgroup import G, P, Q
from .encoding import canonical_json, sha256
from .identity import load_identity
from .logging_utils import get_logger
from .member import connect_and_handshake, do_register_and_login, send_request
from .secure_io import recv_app, send_app
from .vault_crypto import generate_decryption_share, verification_key


def _hex(n: int) -> str:
    return format(n, "x")


def _member_index(name: str) -> int:
    return int(name[1:])


def _share_path(name: str) -> Path:
    return Path(DATA_DIR) / name / "share.json"


def load_own_share(name: str) -> int:
    data = json.loads(_share_path(name).read_text(encoding="utf-8"))
    return int(data["s_i"], 16)


def fetch_commitments(sock, channel, identity, log) -> list[int]:
    send_app(sock, channel, {"type": "get-commitments"})
    reply = recv_app(sock, channel)
    if not reply or not reply.get("ok"):
        raise SystemExit(f"could not fetch commitments: {reply}")
    Cs = [int(c, 16) for c in reply["Cs"]]
    transcript = ["vault-commitments", GROUP, *reply["Cs"]]
    try:
        identity.founder_public_key.verify(bytes.fromhex(reply["sig"]), canonical_json(transcript),
                                            ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise SystemExit("commitments' founder signature is INVALID -- refusing to trust them")
    log.info("commitments verified (founder signature OK), t=%d", len(Cs))
    return Cs


def fetch_vault_ciphertext(sock, channel, identity, log) -> dict:
    send_app(sock, channel, {"type": "get-vault-ciphertext"})
    reply = recv_app(sock, channel)
    if not reply or not reply.get("ok"):
        raise SystemExit(f"could not fetch vault ciphertext: {reply}")
    c1, c2 = int(reply["c1"], 16), int(reply["c2"], 16)
    nonce = bytes.fromhex(reply["nonce"])
    ciphertext = bytes.fromhex(reply["ciphertext"])
    file_hash = sha256(ciphertext).hex()
    transcript = ["vault-ciphertext", GROUP, reply["c1"], reply["c2"], reply["nonce"], file_hash]
    try:
        identity.founder_public_key.verify(bytes.fromhex(reply["sig"]), canonical_json(transcript),
                                            ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise SystemExit("vault ciphertext's founder signature is INVALID -- refusing to trust it")
    log.info("vault ciphertext verified (founder signature OK)")
    return {"c1": c1, "c2": c2, "nonce": nonce, "ciphertext": ciphertext}


def save_opened_vault(name: str, plaintext: bytes, log) -> None:
    out_path = Path(DATA_DIR) / name / "vault_opened.txt"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(plaintext)
    log.info("vault plaintext saved to %s (sha256=%s)", out_path, sha256(plaintext).hex()[:16])
    try:
        print("decrypted vault contents:\n" + plaintext.decode("utf-8"))
    except UnicodeDecodeError:
        print(f"decrypted vault is {len(plaintext)} binary bytes, saved to {out_path}")


def cmd_check_share(identity, sock, channel, log) -> None:
    Cs = fetch_commitments(sock, channel, identity, log)
    i = _member_index(identity.name)
    s_i = load_own_share(identity.name)
    h_i = verification_key(Cs, i, P)
    ok = pow(G, s_i, P) == h_i
    if ok:
        log.info("share check for %s: g^s_i == h_i -- PASSED", identity.name)
        print("share check passed")
    else:
        log.warning("share check for %s: g^s_i != h_i -- FAILED, sending signed complaint", identity.name)
        send_request(sock, channel, identity, "share-complaint",
                     {"reason": "g^s_i does not match h_i from the founder's commitments"}, log)
        print("share check FAILED -- signed complaint sent to the server; refusing to take part in opening the vault")


def cmd_open_request(identity, sock, channel, log) -> None:
    send_request(sock, channel, identity, "open-vault", {}, log)
    print("open-vault request sent; the server has reset its opening round and is waiting for decryption shares")


def cmd_submit_share(identity, sock, channel, log, cheat: bool) -> None:
    Cs = fetch_commitments(sock, channel, identity, log)
    vc = fetch_vault_ciphertext(sock, channel, identity, log)
    i = _member_index(identity.name)
    s_i = load_own_share(identity.name)
    h_i = verification_key(Cs, i, P)

    proof = generate_decryption_share(i, s_i, vc["c1"], h_i, P, Q, G)
    d_to_send = proof["d"]
    if cheat:
        d_to_send = (proof["d"] * G) % P
        log.warning("--cheat: sending d_%d * g instead of the real d_%d (proof will no longer match)", i, i)

    send_app(sock, channel, {
        "type": "vault-share", "d": _hex(d_to_send),
        "T1": _hex(proof["T1"]), "T2": _hex(proof["T2"]), "e": _hex(proof["e"]), "z": _hex(proof["z"]),
    })
    result = recv_app(sock, channel)
    log.info("vault-share result: %s", {k: v for k, v in result.items() if k != "plaintext_b64"} if result else result)
    if not result or not result.get("ok"):
        print("server rejected this share (likely the proof failed -- see server.log):", result)
        return
    if result.get("opened"):
        print(f"VAULT OPENED using members {result['members']}")
        save_opened_vault(identity.name, base64.b64decode(result["plaintext_b64"]), log)
    else:
        print(f"share accepted ({result['accepted_so_far']}/{result['threshold']} so far); vault not yet open")


def cmd_get_result(identity, sock, channel, log) -> None:
    send_app(sock, channel, {"type": "get-vault-result"})
    result = recv_app(sock, channel)
    if result and result.get("opened"):
        print(f"vault is OPEN (opened using members {result['members']})")
        save_opened_vault(identity.name, base64.b64decode(result["plaintext_b64"]), log)
    else:
        print("vault is not open yet")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check-share", "open-request", "submit-share", "get-result"])
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--login-mode", choices=["interactive", "noninteractive", "both"], default="interactive")
    parser.add_argument("--cheat", action="store_true", help="submit-share only: send a corrupted d_i (for the A5 demo)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)

    sock, channel = connect_and_handshake(args.host, args.port, identity, None, log)
    try:
        if not do_register_and_login(sock, channel, identity, log, login_mode=args.login_mode):
            raise SystemExit("login failed")
        if args.action == "check-share":
            cmd_check_share(identity, sock, channel, log)
        elif args.action == "open-request":
            cmd_open_request(identity, sock, channel, log)
        elif args.action == "submit-share":
            cmd_submit_share(identity, sock, channel, log, cheat=args.cheat)
        elif args.action == "get-result":
            cmd_get_result(identity, sock, channel, log)
    finally:
        sock.close()


if __name__ == "__main__":
    main()