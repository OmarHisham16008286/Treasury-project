"""Milestone 1 secure treasury member: signed handshake, AES-GCM channel,
one-time login-secret registration, interactive login, and signed requests."""
import argparse
import json
import socket
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import verify_certificate
from .channel import (
    SecureChannel, SecureChannelError, derive_directional_keys,
    handshake_signing_transcript,
)
from .config import DATA_DIR, GROUP, HOST, SERVER_PORT, validate_group
from .dhgroup import G, P, Q
from .encoding import canonical_json
from .framing import ProtocolError, recv_json, send_json
from .identity import load_identity
from .keys import generate_p256_keypair, public_key_from_point_hex, public_point_hex
from .login import compute_response, generate_commitment, make_noninteractive_response, register_login_secret
from .logging_utils import get_logger
from .secure_io import recv_app, send_app


def _hex(n: int) -> str:
    return format(n, "x")


def _login_secret_path(name: str) -> Path:
    return Path(DATA_DIR) / name / "login_secret.json"


def _last_seq_path(name: str) -> Path:
    return Path(DATA_DIR) / name / "last_seq.txt"


def load_or_create_login_secret(name: str) -> tuple[int, int]:
    path = _login_secret_path(name)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return int(data["x_M"], 16), int(data["X_M"], 16)
    x_M, X_M = register_login_secret(P, Q, G)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"x_M": _hex(x_M), "X_M": _hex(X_M)}), encoding="utf-8")
    return x_M, X_M


def next_sequence_number(name: str) -> int:
    path = _last_seq_path(name)
    last = int(path.read_text()) if path.exists() else 0
    nxt = last + 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(nxt))
    return nxt


def connect_and_handshake(host, port, identity, weak, log):
    """Returns (sock, channel) after a completed handshake."""
    sock = socket.create_connection((host, port))
    ephemeral_priv = generate_p256_keypair()
    X_hex = public_point_hex(ephemeral_priv.public_key())

    send_json(sock, {"cert": identity.certificate, "X": X_hex})

    resp = recv_json(sock)
    if not isinstance(resp, dict) or "cert" not in resp or "Y" not in resp:
        raise ConnectionError("malformed handshake reply from server")
    server_cert = resp["cert"]
    Y_hex = resp["Y"]

    if not verify_certificate(server_cert, identity.founder_public_key, "server"):
        raise ConnectionError("server certificate INVALID")
    log.info("server certificate OK (group %s)", GROUP)

    server_handshake_pub = public_key_from_point_hex(Y_hex)
    from .keys import public_key_from_pem
    server_identity_pub = public_key_from_pem(server_cert["public_key"])

    if weak == "unsigned-handshake":
        log.warning("weak unsigned-handshake: not verifying/sending handshake signatures")
        send_json(sock, {})
    else:
        if "sig" not in resp:
            raise ConnectionError("server did not sign the handshake, rejecting")
        payload = handshake_signing_transcript("hs-server", identity.name, X_hex, Y_hex)
        try:
            server_identity_pub.verify(bytes.fromhex(resp["sig"]), canonical_json(payload),
                                        ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            raise ConnectionError("server handshake signature INVALID, rejecting")
        log.info("server signature OK")
        my_payload = handshake_signing_transcript("hs-member", identity.name, X_hex, Y_hex)
        signature = identity.private_key.sign(canonical_json(my_payload), ec.ECDSA(hashes.SHA256()))
        send_json(sock, {"sig": signature.hex()})

    if weak == "no-encryption":
        log.warning("weak no-encryption: sending/receiving PLAINTEXT frames "
                   "(no AES-GCM channel established)")
        return sock, None

    shared_secret = ephemeral_priv.exchange(ec.ECDH(), server_handshake_pub)
    m2s_key, s2m_key = derive_directional_keys(shared_secret, identity.name, X_hex, Y_hex)
    channel = SecureChannel(send_key=m2s_key, receive_key=s2m_key)
    log.info("secure channel established with server")
    return sock, channel


def do_register(sock, channel, identity, log) -> tuple[int, int]:
    x_M, X_M = load_or_create_login_secret(identity.name)
    send_app(sock, channel, {"type": "register", "X_M": _hex(X_M)})
    ack = recv_app(sock, channel)
    log.info("registration: %s", ack)
    return x_M, X_M


def do_interactive_login(sock, channel, identity, log, x_M, X_M) -> bool:
    k, R = generate_commitment(P, Q, G)
    send_app(sock, channel, {"type": "login-commit", "R": _hex(R)})
    challenge = recv_app(sock, channel)
    e = int(challenge["e"], 16)
    z = compute_response(k, x_M, e, Q)
    send_app(sock, channel, {"type": "login-response", "z": _hex(z)})
    result = recv_app(sock, channel)
    log.info("interactive login result: %s", result)
    return bool(result and result.get("ok"))


def do_noninteractive_login(sock, channel, identity, log, x_M, X_M) -> bool:
    send_app(sock, channel, {"type": "noninteractive-login-request"})
    nonce_msg = recv_app(sock, channel)
    N = int(nonce_msg["N"], 16)
    R, z = make_noninteractive_response(identity.name, x_M, X_M, N, P, Q, G)
    send_app(sock, channel, {"type": "noninteractive-login-response", "R": _hex(R), "z": _hex(z)})
    result = recv_app(sock, channel)
    log.info("non-interactive login result: %s", result)
    return bool(result and result.get("ok"))


def do_register_and_login(sock, channel, identity, log, login_mode: str = "interactive") -> bool:
    """login_mode: 'interactive', 'noninteractive', or 'both' (both must succeed)."""
    x_M, X_M = do_register(sock, channel, identity, log)
    if login_mode == "interactive":
        return do_interactive_login(sock, channel, identity, log, x_M, X_M)
    if login_mode == "noninteractive":
        return do_noninteractive_login(sock, channel, identity, log, x_M, X_M)
    if login_mode == "both":
        ok1 = do_interactive_login(sock, channel, identity, log, x_M, X_M)
        ok2 = do_noninteractive_login(sock, channel, identity, log, x_M, X_M)
        return ok1 and ok2
    raise ValueError(f"unknown login_mode {login_mode!r}")


def send_request(sock, channel, identity, op: str, body: dict, log):
    from .requests import sign_request
    seq = next_sequence_number(identity.name)
    request = sign_request(identity.private_key, GROUP, identity.name, seq, op, body)
    request["type"] = "request"
    send_app(sock, channel, request)
    result = recv_app(sock, channel)
    log.info("request %s seq %d: server says %s", op, seq, result)
    return result


def repl(sock, channel, identity, log):
    print("Logged in. Commands: 'spend AMOUNT REASON', 'raw OP JSON_BODY', 'ledger', 'quit'")
    while True:
        try:
            line = input(f"{identity.name}> ").strip()
        except EOFError:
            break
        if not line or line in ("quit", "exit"):
            break
        parts = line.split(maxsplit=2)
        try:
            if parts[0] == "spend" and len(parts) >= 3:
                amount = int(parts[1])
                reason = parts[2]
                send_request(sock, channel, identity, "spend", {"amount": amount, "reason": reason}, log)
            elif parts[0] == "raw" and len(parts) == 3:
                op = parts[1]
                body = json.loads(parts[2])
                send_request(sock, channel, identity, op, body, log)
            elif parts[0] == "ledger":
                send_app(sock, channel, {"type": "list-ledger"})
                result = recv_app(sock, channel)
                if result and result.get("ok"):
                    print("ledger:")
                    for entry in result["entries"]:
                        print(" ", entry)
                else:
                    print("could not fetch ledger:", result)
            else:
                print("unrecognized command")
        except (SecureChannelError, ProtocolError) as exc:
            log.warning("channel closed: %s", exc)
            break
        except (ValueError, IndexError, json.JSONDecodeError) as exc:
            print(f"bad command: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=["unsigned-handshake", "no-encryption"], default=None)
    parser.add_argument("--login-mode", choices=["interactive", "noninteractive", "both"],
                        default="interactive")
    parser.add_argument("--send", action="append", default=[],
                        help="op:json_body, e.g. spend:{\"amount\":50,\"reason\":\"pizza\"}; "
                             "repeatable; if given, send these then exit instead of REPL")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)

    sock, channel = connect_and_handshake(args.host, args.port, identity, args.weak, log)
    try:
        ok = do_register_and_login(sock, channel, identity, log, login_mode=args.login_mode)
        if not ok:
            log.error("login failed, exiting")
            return
        if args.send:
            for item in args.send:
                op, _, body_json = item.partition(":")
                send_request(sock, channel, identity, op, json.loads(body_json), log)
        else:
            repl(sock, channel, identity, log)
    finally:
        sock.close()


if __name__ == "__main__":
    main()