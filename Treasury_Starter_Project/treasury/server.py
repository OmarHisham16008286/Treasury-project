"""Milestone 1+2 secure treasury server: signed handshake, AES-GCM channel,
interactive/non-interactive login, signed/replay-protected requests, and
the Milestone 2 threshold vault (commitments, decryption shares, combine)."""
import argparse
import base64
import json
import socket
import threading
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .certificates import verify_certificate
from .channel import (
    SecureChannel, SecureChannelError, derive_directional_keys,
    handshake_signing_transcript,
)
from .config import DATA_DIR, GROUP, HOST, SERVER_PORT, load_group_params, validate_group
from .dhgroup import G, P, Q
from .encoding import canonical_json
from .framing import ProtocolError, recv_json, send_json
from .identity import load_identity
from .keys import generate_p256_keypair, public_key_from_pem, public_key_from_point_hex, public_point_hex
from .login import generate_challenge, verify_interactive_login, verify_noninteractive_login
from .logging_utils import get_logger
from .requests import verify_request
from .secure_io import recv_app, send_app
from .vault_crypto import combine_shares, elgamal_decrypt, verify_decryption_share, verification_key

# Server-wide state, shared across all member connections/threads.
_lock = threading.Lock()
_registered_X_M: dict[str, int] = {}
_last_sequence: dict[str, int] = {}
_ledger: list[dict] = []
_used_login_nonces: set[int] = set()  # every N ever accepted, across all connections

# Milestone 2 vault SESSION state (not founder-authored data -- see
# load_vault_commitments/load_vault_ciphertext below for that).
_vault_round_shares: dict[int, int] = {}   # member index -> accepted d_i, for the CURRENT round
_vault_opened = False
_vault_plaintext: bytes | None = None
_vault_opened_members: list[int] = []


def _hex(n: int) -> str:
    return format(n, "x")


def _short(hex_str: str) -> str:
    return hex_str[:8]


def _member_index(name: str) -> int:
    return int(name[1:])


def load_vault_commitments() -> dict | None:
    """Reads runtime/data/vault_commitments.json, written once by founder.py.
    Re-read on every request (not cached) so a fresh founder setup is picked
    up without restarting the server. Returns None if not set up yet."""
    path = Path(DATA_DIR) / "vault_commitments.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"Cs": [int(c, 16) for c in data["Cs"]], "Cs_hex": data["Cs"], "sig": data["sig"]}


def load_vault_ciphertext() -> dict | None:
    """Reads runtime/data/vault_ciphertext.json, written once by founder.py."""
    path = Path(DATA_DIR) / "vault_ciphertext.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "c1": int(data["c1"], 16), "c2": int(data["c2"], 16),
        "c1_hex": data["c1"], "c2_hex": data["c2"],
        "nonce": bytes.fromhex(data["nonce"]), "nonce_hex": data["nonce"],
        "ciphertext": bytes.fromhex(data["ciphertext"]), "ciphertext_hex": data["ciphertext"],
        "file_hash": data["file_hash"], "sig": data["sig"],
    }


def _try_combine_and_open(log, t_val: int, vc: dict) -> None:
    """Caller must hold _lock. Attempts to open the vault if the current
    round has >= t accepted shares and it isn't already open."""
    global _vault_opened, _vault_plaintext, _vault_opened_members
    if _vault_opened or len(_vault_round_shares) < t_val:
        return
    D = combine_shares(_vault_round_shares, Q, P)
    m = elgamal_decrypt(vc["c2"], D, P)
    from .vault_crypto import derive_vault_key
    key = derive_vault_key(m, P)
    try:
        plaintext = AESGCM(key).decrypt(vc["nonce"], vc["ciphertext"], None)
    except Exception:
        log.warning("vault combine with members %s: AES-GCM decryption FAILED -- "
                   "vault NOT opened (a bad share likely got through)",
                   sorted(_vault_round_shares.keys()))
        return
    _vault_opened = True
    _vault_plaintext = plaintext
    _vault_opened_members = sorted(_vault_round_shares.keys())
    from .encoding import sha256
    log.info("VAULT OPENED using members %s (%d bytes, sha256=%s)",
             _vault_opened_members, len(plaintext), sha256(plaintext).hex()[:16])


def handle_connection(conn: socket.socket, addr, identity, weak, log) -> None:
    member_name = None
    t_val, n_val, member_names = load_group_params()  # fresh per connection: founder may have (re)run since server start
    try:
        first = recv_json(conn)
        if not isinstance(first, dict):
            log.warning("malformed initial message from %s", addr)
            return

        if "cert" not in first or "X" not in first:
            log.warning("handshake from %s: malformed initial message", addr)
            return

        member_cert = first["cert"]
        X_hex = first["X"]
        member_name = member_cert.get("name") if isinstance(member_cert, dict) else None

        if member_name not in member_names:
            log.warning("handshake from %s: unexpected member name %r", addr, member_name)
            return
        if not verify_certificate(member_cert, identity.founder_public_key, member_name):
            log.warning("handshake from %s: certificate INVALID (name=%s)", addr, member_name)
            return
        log.info("handshake from %s: certificate OK (group %s)", member_name, GROUP)

        member_handshake_pub = public_key_from_point_hex(X_hex)
        member_identity_pub = public_key_from_pem(member_cert["public_key"])

        ephemeral_priv = generate_p256_keypair()
        Y_hex = public_point_hex(ephemeral_priv.public_key())

        reply = {"cert": identity.certificate, "Y": Y_hex}
        if weak != "unsigned-handshake":
            payload = handshake_signing_transcript("hs-server", member_name, X_hex, Y_hex)
            signature = identity.private_key.sign(canonical_json(payload), ec.ECDSA(hashes.SHA256()))
            reply["sig"] = signature.hex()
        send_json(conn, reply)

        second = recv_json(conn)
        if weak == "unsigned-handshake":
            log.warning("weak unsigned-handshake: skipping handshake signature checks for %s", member_name)
        else:
            if not isinstance(second, dict) or "sig" not in second:
                log.warning("handshake from %s: missing member signature, rejected", member_name)
                return
            payload = handshake_signing_transcript("hs-member", member_name, X_hex, Y_hex)
            try:
                member_identity_pub.verify(bytes.fromhex(second["sig"]), canonical_json(payload),
                                            ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError):
                log.warning("handshake from %s: member signature INVALID, rejected", member_name)
                return
            log.info("handshake from %s: signature OK (group %s)", member_name, GROUP)

        if weak == "no-encryption":
            log.warning("weak no-encryption: sending/receiving PLAINTEXT frames with %s "
                       "(no AES-GCM channel established)", member_name)
            channel = None
        else:
            shared_secret = ephemeral_priv.exchange(ec.ECDH(), member_handshake_pub)
            m2s_key, s2m_key = derive_directional_keys(shared_secret, member_name, X_hex, Y_hex)
            channel = SecureChannel(send_key=s2m_key, receive_key=m2s_key)
            log.info("secure channel established with %s", member_name)

        logged_in = False
        pending_R, pending_e = None, None
        pending_N = None

        while True:
            try:
                msg = recv_app(conn, channel)
            except (SecureChannelError, ProtocolError) as exc:
                log.warning("%s: frame rejected (%s); closing connection", member_name, exc)
                return
            if msg is None:
                log.info("%s disconnected", member_name)
                return

            mtype = msg.get("type")

            if mtype == "register":
                X_M = int(msg["X_M"], 16)
                with _lock:
                    first_time = member_name not in _registered_X_M
                    if first_time:
                        _registered_X_M[member_name] = X_M
                if first_time:
                    log.info("registered login key for %s: X_M=%s", member_name, _short(msg["X_M"]))
                else:
                    log.info("%s attempted re-registration; keeping first-registered key", member_name)
                send_app(conn, channel, {"type": "register-ack", "ok": True})

            elif mtype == "login-commit":
                pending_R = int(msg["R"], 16)
                pending_e = generate_challenge()
                send_app(conn, channel, {"type": "login-challenge", "e": _hex(pending_e)})

            elif mtype == "login-response":
                z = int(msg["z"], 16)
                with _lock:
                    X_M = _registered_X_M.get(member_name)
                ok = (X_M is not None and pending_R is not None and pending_e is not None
                      and verify_interactive_login(pending_R, z, pending_e, X_M, P, Q, G))
                logged_in = logged_in or ok
                log.info("login %s: R=%s e=%s z=%s g^z = R*X^e: %s",
                         member_name, _short(_hex(pending_R)), _short(_hex(pending_e)),
                         _short(_hex(z)), "OK" if ok else "FAILED")
                send_app(conn, channel, {"type": "login-result", "ok": ok})
                pending_R, pending_e = None, None

            elif mtype == "noninteractive-login-request":
                pending_N = generate_challenge()
                send_app(conn, channel, {"type": "noninteractive-login-nonce", "N": _hex(pending_N)})

            elif mtype == "noninteractive-login-response":
                R = int(msg["R"], 16)
                z = int(msg["z"], 16)
                with _lock:
                    X_M = _registered_X_M.get(member_name)
                    N_already_used = pending_N in _used_login_nonces if pending_N is not None else True
                ok = (X_M is not None and pending_N is not None and not N_already_used
                      and verify_noninteractive_login(R, z, pending_N, member_name, X_M, P, Q, G))
                if ok:
                    with _lock:
                        _used_login_nonces.add(pending_N)
                logged_in = logged_in or ok
                log.info("non-interactive login %s: N=%s R=%s z=%s: %s",
                         member_name, _short(_hex(pending_N)) if pending_N is not None else "?",
                         _short(_hex(R)), _short(_hex(z)), "OK" if ok else "FAILED")
                send_app(conn, channel, {"type": "noninteractive-login-result", "ok": ok})
                pending_N = None

            elif mtype == "request":
                if not logged_in:
                    send_app(conn, channel, {"type": "request-result", "ok": False, "error": "not logged in"})
                    continue
                with _lock:
                    last = _last_sequence.get(member_name, 0)
                ok = verify_request(member_identity_pub, GROUP, member_name, msg, last)
                if ok:
                    with _lock:
                        _last_sequence[member_name] = msg["seq"]
                        _ledger.append({"name": member_name, "op": msg["op"],
                                         "seq": msg["seq"], "body": msg["body"]})
                        if msg["op"] == "open-vault":
                            global _vault_round_shares, _vault_opened, _vault_plaintext, _vault_opened_members
                            _vault_round_shares, _vault_opened = {}, False
                            _vault_plaintext, _vault_opened_members = None, []
                    log.info("request %s seq %s %s %s: signature OK, added to ledger",
                             member_name, msg["seq"], msg["op"], msg["body"])
                    if msg["op"] == "open-vault":
                        log.info("vault opening round reset by %s; waiting for %d decryption shares", member_name, t_val)
                else:
                    log.warning("request %s seq %s: signature/sequence check FAILED, rejected",
                               member_name, msg.get("seq"))
                send_app(conn, channel, {"type": "request-result", "ok": ok})

            elif mtype == "list-ledger":
                if not logged_in:
                    send_app(conn, channel, {"type": "ledger", "ok": False, "error": "not logged in"})
                    continue
                with _lock:
                    entries = list(_ledger)
                send_app(conn, channel, {"type": "ledger", "ok": True, "entries": entries})

            elif mtype == "get-commitments":
                if not logged_in:
                    send_app(conn, channel, {"type": "commitments", "ok": False, "error": "not logged in"})
                    continue
                commitments = load_vault_commitments()
                if commitments is None:
                    send_app(conn, channel, {"type": "commitments", "ok": False, "error": "not set up yet"})
                else:
                    send_app(conn, channel, {"type": "commitments", "ok": True,
                                             "Cs": commitments["Cs_hex"], "sig": commitments["sig"]})

            elif mtype == "get-vault-ciphertext":
                if not logged_in:
                    send_app(conn, channel, {"type": "vault-ciphertext", "ok": False, "error": "not logged in"})
                    continue
                vc = load_vault_ciphertext()
                if vc is None:
                    send_app(conn, channel, {"type": "vault-ciphertext", "ok": False, "error": "not set up yet"})
                else:
                    send_app(conn, channel, {
                        "type": "vault-ciphertext", "ok": True,
                        "c1": vc["c1_hex"], "c2": vc["c2_hex"],
                        "nonce": vc["nonce_hex"], "ciphertext": vc["ciphertext_hex"], "sig": vc["sig"],
                    })

            elif mtype == "vault-share":
                if not logged_in:
                    send_app(conn, channel, {"type": "vault-share-result", "ok": False, "error": "not logged in"})
                    continue
                commitments, vc = load_vault_commitments(), load_vault_ciphertext()
                if commitments is None or vc is None:
                    send_app(conn, channel, {"type": "vault-share-result", "ok": False, "error": "vault not set up yet"})
                    continue
                i = _member_index(member_name)
                d_i = int(msg["d"], 16)
                h_i = verification_key(commitments["Cs"], i, P)
                if weak == "no-proof":
                    proof_ok = True
                    log.warning("weak no-proof: accepting vault share from %s WITHOUT verifying its proof", member_name)
                else:
                    T1, T2 = int(msg["T1"], 16), int(msg["T2"], 16)
                    e, z = int(msg["e"], 16), int(msg["z"], 16)
                    proof_ok = verify_decryption_share(i, vc["c1"], h_i, d_i, T1, T2, e, z, P, Q, G)
                if not proof_ok:
                    log.warning("vault share from %s: proof FAILED, rejected", member_name)
                    send_app(conn, channel, {"type": "vault-share-result", "ok": False, "error": "proof failed"})
                    continue
                with _lock:
                    _vault_round_shares[i] = d_i
                    accepted_count = len(_vault_round_shares)
                    log.info("vault share from %s: accepted (%d/%d so far)", member_name, accepted_count, t_val)
                    _try_combine_and_open(log, t_val, vc)
                    opened, members, plaintext = _vault_opened, _vault_opened_members, _vault_plaintext
                if opened:
                    send_app(conn, channel, {"type": "vault-share-result", "ok": True, "opened": True,
                                             "members": members, "plaintext_b64": base64.b64encode(plaintext).decode()})
                else:
                    send_app(conn, channel, {"type": "vault-share-result", "ok": True, "opened": False,
                                             "accepted_so_far": accepted_count, "threshold": t_val})

            elif mtype == "get-vault-result":
                with _lock:
                    opened, members, plaintext = _vault_opened, _vault_opened_members, _vault_plaintext
                if opened:
                    send_app(conn, channel, {"type": "vault-result", "ok": True, "opened": True,
                                             "members": members, "plaintext_b64": base64.b64encode(plaintext).decode()})
                else:
                    send_app(conn, channel, {"type": "vault-result", "ok": True, "opened": False})

            else:
                log.warning("%s: unknown message type %r", member_name, mtype)
                send_app(conn, channel, {"type": "error", "error": "unknown type"})

    except (ProtocolError, ConnectionError, OSError) as exc:
        log.warning("connection %s (%s) failed: %s", addr, member_name, exc)
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=["unsigned-handshake", "no-encryption", "no-proof"], default=None)
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)
    if args.weak:
        log.warning("running with --weak %s", args.weak)
    t_val, n_val, member_names = load_group_params()
    log.info("group params at startup: t=%d n=%d members=%s (re-read fresh per connection)",
             t_val, n_val, member_names)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen()
        log.info("listening on %s:%d", args.host, args.port)
        while True:
            conn, addr = listener.accept()
            thread = threading.Thread(
                target=handle_connection, args=(conn, addr, identity, args.weak, log), daemon=True
            )
            thread.start()


if __name__ == "__main__":
    main()