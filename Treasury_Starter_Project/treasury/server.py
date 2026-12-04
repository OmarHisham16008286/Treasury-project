"""Milestone 1 secure treasury server: signed handshake, AES-GCM channel,
interactive login, and signed/replay-protected requests."""
import argparse
import socket
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import verify_certificate
from .channel import (
    SecureChannel, SecureChannelError, derive_directional_keys,
    handshake_signing_transcript,
)
from .config import GROUP, HOST, MEMBER_NAMES, SERVER_PORT, validate_group
from .dhgroup import G, P, Q
from .encoding import canonical_json
from .framing import ProtocolError, recv_json, send_json
from .identity import load_identity
from .keys import generate_p256_keypair, public_key_from_pem, public_key_from_point_hex, public_point_hex
from .login import generate_challenge, verify_interactive_login, verify_noninteractive_login
from .logging_utils import get_logger
from .requests import verify_request
from .secure_io import recv_app, send_app

# Server-wide state, shared across all member connections/threads.
_lock = threading.Lock()
_registered_X_M: dict[str, int] = {}
_last_sequence: dict[str, int] = {}
_ledger: list[dict] = []
_used_login_nonces: set[int] = set()  # every N ever accepted, across all connections


def _hex(n: int) -> str:
    return format(n, "x")


def _short(hex_str: str) -> str:
    return hex_str[:8]


def handle_connection(conn: socket.socket, addr, identity, weak, log) -> None:
    member_name = None
    try:
        first = recv_json(conn)
        if not isinstance(first, dict) or "cert" not in first or "X" not in first:
            log.warning("handshake from %s: malformed initial message", addr)
            return

        member_cert = first["cert"]
        X_hex = first["X"]
        member_name = member_cert.get("name") if isinstance(member_cert, dict) else None

        if member_name not in MEMBER_NAMES:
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
                pending_N = generate_challenge()  # a fresh random 128-bit N, same generator as e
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
                    log.info("request %s seq %s %s %s: signature OK, added to ledger",
                             member_name, msg["seq"], msg["op"], msg["body"])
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
    parser.add_argument("--weak", choices=["unsigned-handshake", "no-encryption"], default=None)
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)
    if args.weak:
        log.warning("running with --weak %s", args.weak)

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