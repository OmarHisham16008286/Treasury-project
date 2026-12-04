"""Show-live helper for Milestone 1's bullet:
'A changed or replayed encrypted frame closes the connection.'

Logs in normally as a real member, builds one legitimate signed
request, encrypts it exactly once, and then either:
  --case tamper  : flips one bit of the ciphertext and sends that
  --case replay  : sends the untouched legitimate frame, then sends
                   the IDENTICAL frame bytes a second time (replay)
Either way the server must close the connection on the bad frame.
Watch server.log at the same time to see "frame rejected ... closing
connection".
"""
import argparse
import json

from .config import GROUP, HOST, SERVER_PORT, validate_group
from .framing import recv_frame, send_frame
from .identity import load_identity
from .logging_utils import get_logger
from .member import connect_and_handshake, do_register_and_login, next_sequence_number
from .requests import sign_request


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, choices=["tamper", "replay"])
    parser.add_argument("--name", default="M1")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)

    sock, channel = connect_and_handshake(args.host, args.port, identity, None, log)
    if channel is None:
        raise SystemExit("this demo needs the secure (encrypted) channel -- don't pass --weak")
    if not do_register_and_login(sock, channel, identity, log):
        raise SystemExit("login failed, aborting demo")

    seq = next_sequence_number(args.name)
    request = sign_request(identity.private_key, GROUP, args.name, seq, "spend",
                            {"amount": 1, "reason": "frame-attack-demo"})
    request["type"] = "request"
    plaintext = json.dumps(request, separators=(",", ":")).encode("utf-8")
    good_frame = channel.encrypt(plaintext)

    if args.case == "replay":
        print("sending the legitimate frame once (should succeed)...")
        send_frame(sock, good_frame)
        first_reply = recv_frame(sock)
        print("  server replied:", "(a frame -- ok)" if first_reply else "CLOSED (unexpected!)")

        print("resending the EXACT SAME frame bytes again (replay)...")
        send_frame(sock, good_frame)
        second_reply = recv_frame(sock)
        if not second_reply:
            print("  server closed the connection on replay, as expected "
                  "(nonce counter was already used)")
        else:
            print("  UNEXPECTED: server replied again:", second_reply)
    else:
        tampered = bytearray(good_frame)
        tampered[-1] ^= 0xFF  # corrupt the AES-GCM authentication tag
        print("sending a frame with one flipped byte (breaks the GCM tag)...")
        send_frame(sock, bytes(tampered))
        reply = recv_frame(sock)
        if not reply:
            print("  server closed the connection on the tampered frame, as expected")
        else:
            print("  UNEXPECTED: server replied:", reply)

    sock.close()


if __name__ == "__main__":
    main() 