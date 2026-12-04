"""Milestone 1 secure channel: ECDH handshake keys, HKDF derivation and
the AES-256-GCM framed channel used for every message after the handshake."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .encoding import canonical_json, sha256
from .keys import generate_p256_keypair  # re-exported for convenience


class SecureChannelError(Exception):
    """Raised when a frame fails to decrypt or arrives out of order."""


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def handshake_signing_transcript(label: str, member_name: str, X_hex: str, Y_hex: str) -> list:
    """["hs-server", GROUP, name, X, Y] or ["hs-member", GROUP, name, X, Y] --
    what each side signs to bind the ephemeral values to its certified key."""
    return [label, GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                             X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256, no salt, info = 'ICS505|'+GROUP+'|channel|' followed by
    SHA-256(canonical_json(['hs', GROUP, member_name, X_hex, Y_hex])).
    Returns (member_to_server_key, server_to_member_key), 32 bytes each."""
    transcript_hash = sha256(canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex)))
    info = b"ICS505|" + GROUP.encode("utf-8") + b"|channel|" + transcript_hash
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return okm[:32], okm[32:]


class SecureChannel:
    """AES-256-GCM framed channel with strict per-direction counters.

    A frame is the 12-byte big-endian nonce counter followed by the
    AES-GCM ciphertext+tag. Each direction starts its counter at 0.
    The receiver must reject a frame whose counter isn't the next
    expected value, or whose authentication tag fails to verify.
    """

    def __init__(self, send_key: bytes, receive_key: bytes):
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0
        self._send_aead = AESGCM(send_key)
        self._receive_aead = AESGCM(receive_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = self.send_counter.to_bytes(12, "big")
        ciphertext = self._send_aead.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return nonce + ciphertext

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < 12:
            raise SecureChannelError("frame too short to contain a nonce")
        nonce, ciphertext = frame[:12], frame[12:]
        counter = int.from_bytes(nonce, "big")
        if counter != self.receive_counter:
            raise SecureChannelError(
                f"unexpected nonce counter: got {counter}, expected {self.receive_counter}"
            )
        try:
            plaintext = self._receive_aead.decrypt(nonce, ciphertext, None)
        except Exception as exc:  # AES-GCM tag failure, corrupted/tampered frame
            raise SecureChannelError("AES-GCM decryption failed") from exc
        self.receive_counter += 1
        return plaintext