"""Send/receive JSON application messages after the handshake.

Two transports share the same message-level API:
  - encrypted (the secure version): SecureChannel + the raw-bytes frame
    format from framing.py (send_frame/recv_frame)
  - plaintext (the --weak no-encryption mode): plain JSON frames via
    framing.send_json/recv_json, with no SecureChannel at all

send_app/recv_app pick the transport based on whether a channel object
is given (encrypted) or None (plaintext). All application logic in
server.py/member.py goes through these two functions so the message
handling code itself doesn't need to know which mode it's in.
"""
import json
import socket

from .channel import SecureChannel
from .framing import recv_frame, recv_json, send_frame, send_json


def send_secure(sock: socket.socket, channel: SecureChannel, message: dict) -> None:
    plaintext = json.dumps(message, separators=(",", ":")).encode("utf-8")
    send_frame(sock, channel.encrypt(plaintext))


def recv_secure(sock: socket.socket, channel: SecureChannel):
    frame = recv_frame(sock)
    if not frame:
        return None
    plaintext = channel.decrypt(frame)
    return json.loads(plaintext.decode("utf-8"))


def send_app(sock: socket.socket, channel, message: dict) -> None:
    """channel=None -> plaintext JSON frame (weak no-encryption mode).
    channel=SecureChannel -> AES-GCM encrypted frame (secure mode)."""
    if channel is None:
        send_json(sock, message)
    else:
        send_secure(sock, channel, message)


def recv_app(sock: socket.socket, channel):
    """Mirrors send_app. Returns None if the peer closed the connection."""
    if channel is None:
        return recv_json(sock)
    return recv_secure(sock, channel)