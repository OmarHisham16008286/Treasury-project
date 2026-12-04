"""Load a program's own identity (private key + certificate) and the
founder's public key, as written by `founder.py`."""
import json
from dataclasses import dataclass
from pathlib import Path

from .config import DATA_DIR
from .keys import load_private_key, load_text, public_key_from_pem


@dataclass
class Identity:
    name: str
    private_key: object          # EllipticCurvePrivateKey, for ECDSA signing
    certificate: dict            # this program's founder-signed certificate
    founder_public_key: object   # EllipticCurvePublicKey, to verify others' certs


def load_identity(name: str) -> Identity:
    data_dir = Path(DATA_DIR)
    private_key = load_private_key(data_dir / name / "private_key.pem")
    certificate = json.loads(load_text(data_dir / name / "certificate.json"))
    founder_public_key = public_key_from_pem(load_text(data_dir / "founder_public.pem"))
    return Identity(name=name, private_key=private_key,
                     certificate=certificate, founder_public_key=founder_public_key)