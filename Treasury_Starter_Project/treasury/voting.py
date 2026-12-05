"""Milestone 3 encrypted yes/no ballots and aggregate decryption.

Votes are ElGamal-encrypted under the vault public key h (from Milestone
2), individually signed, then multiplied ciphertext-by-ciphertext. Any t
members can then decrypt only the aggregate, revealing the total yes
count without ever opening an individual ballot.
"""
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


def encrypt_vote(vote: int, h: int, p: int, q: int, g: int) -> tuple[int, int, int]:
    """ElGamal-encrypt v in {0,1}: c1 = g^r, c2 = g^v * h^r mod p.
    Returns (r, c1, c2); the caller must discard r after use."""
    if vote not in (0, 1):
        raise ValueError("vote must be 0 (no) or 1 (yes)")
    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (pow(g, vote, p) * pow(h, r, p)) % p
    return r, c1, c2


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: int, c2: int) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def verify_ballot(public_key, group: str, member_name: str, vote_number: int,
                  c1: int, c2: int, sig_hex: str) -> bool:
    """ECDSA-verify the ballot signature over canonical_json(ballot_transcript)."""
    try:
        sig = bytes.fromhex(sig_hex)
    except (TypeError, ValueError):
        return False
    transcript = ballot_transcript(group, member_name, vote_number, c1, c2)
    try:
        public_key.verify(sig, canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def aggregate_ballots(ballots: list[tuple[int, int]], p: int) -> tuple[int, int]:
    """Multiply c1's into C1 and c2's into C2 mod p.

    Because ElGamal is multiplicatively homomorphic, with R = sum(r_i) and
    T = sum(v_i):
        C1 = g^R
        C2 = g^T * h^R
    so C2 * (C1^s)^-1 = g^T once t members decrypt C1 with their shares.
    """
    C1 = 1
    C2 = 1
    for c1, c2 in ballots:
        C1 = (C1 * c1) % p
        C2 = (C2 * c2) % p
    return C1, C2


def brute_force_yes_count(m: int, p: int, g: int, max_n: int) -> int | None:
    """Given m = g^T mod p, find the unique T in [0, max_n] by trying each
    exponent. Returns None if no match in range (decryption incorrect, or
    T > max_n, which cannot happen if every ballot was valid)."""
    candidate = 1
    for T in range(0, max_n + 1):
        if candidate == m:
            return T
        candidate = (candidate * g) % p
    return None