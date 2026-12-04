"""P-256 key generation, PEM (de)serialization and point <-> hex helpers.

The same P-256 keypair type is used for two different purposes:
  - long-term IDENTITY keys (certified by the founder, used for ECDSA
    signatures on handshakes and requests)
  - fresh EPHEMERAL keys (one per connection, used only for ECDH to
    derive the channel's shared secret)
Both are ordinary `cryptography` EllipticCurvePrivateKey objects on
SECP256R1 ("P-256"); the curve supports both .sign()/.verify() (ECDSA)
and .exchange() (ECDH).
"""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURVE = ec.SECP256R1()


def generate_p256_keypair():
    """Generate a fresh P-256 private key. Returns the private key object;
    get the public key with `private_key.public_key()`."""
    return ec.generate_private_key(CURVE)


def private_key_to_pem(private_key) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_key_from_pem(pem_bytes: bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key_from_pem(pem_text: str):
    return serialization.load_pem_public_key(pem_text.encode("ascii"))


def public_point_hex(public_key) -> str:
    """Uncompressed-point hex encoding of a public key, used for the
    handshake's X and Y values."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    ).hex()


def public_key_from_point_hex(point_hex: str):
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(point_hex))


def save_private_key(path: Path, private_key) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(private_key_to_pem(private_key))


def load_private_key(path: Path):
    return private_key_from_pem(path.read_bytes())


def save_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")