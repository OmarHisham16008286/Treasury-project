"""Milestone 1 certificate structure: founder-signed identity binding."""
from dataclasses import dataclass, asdict
from datetime import date, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                        expires: str) -> Certificate:
    """Sign canonical_json(unsigned_fields) with the founder's ECDSA key."""
    cert = Certificate(group=GROUP, name=name, public_key=public_key_pem, expires=expires)
    signature = founder_private_key.sign(
        canonical_json(cert.unsigned_fields()), ec.ECDSA(hashes.SHA256())
    )
    cert.sig = signature.hex()
    return cert


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    """Verify founder signature, GROUP, expected name and expiry date."""
    try:
        required = {"group", "name", "public_key", "expires", "sig"}
        if not isinstance(certificate, dict) or not required.issubset(certificate):
            return False
        if certificate["group"] != GROUP:
            return False
        if certificate["name"] != expected_name:
            return False
        try:
            expires_on = date.fromisoformat(certificate["expires"])
        except ValueError:
            return False
        if expires_on < datetime.utcnow().date():
            return False
        unsigned = {k: v for k, v in certificate.items() if k != "sig"}
        signature = bytes.fromhex(certificate["sig"])
        founder_public_key.verify(signature, canonical_json(unsigned), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False