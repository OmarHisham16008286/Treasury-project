"""Milestone 1 signed requests and sequence-number replay protection."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """ECDSA-sign canonical_json(request_transcript(...)) and package the
    full signed request the server expects."""
    transcript = request_transcript(group, name, seq, op, body)
    signature = private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    return {"op": op, "seq": seq, "body": body, "sig": signature.hex()}


def verify_request(public_key, group: str, name: str, request: dict, last_sequence: int) -> bool:
    """Verify the signature over the exact transcript and require
    seq > last_sequence (strictly increasing, so replays are rejected)."""
    try:
        seq = request["seq"]
        op = request["op"]
        body = request["body"]
        signature = bytes.fromhex(request["sig"])
    except (KeyError, ValueError, TypeError):
        return False
    if not isinstance(seq, int) or seq <= last_sequence:
        return False
    transcript = request_transcript(group, name, seq, op, body)
    try:
        public_key.verify(signature, canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False