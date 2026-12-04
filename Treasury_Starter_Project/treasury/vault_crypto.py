"""Milestone 2 ElGamal vault encryption and the Chaum-Pedersen-style
decryption-share proof, over the same RFC3526 group used for login."""
import secrets

from .config import GROUP
from .encoding import H


def commitments_from_coeffs(coeffs: list[int], p: int, g: int) -> list[int]:
    """C_k = g^{a_k} mod p for each polynomial coefficient a_k (k=0..t-1).
    C_0 = g^s is the vault's public key h."""
    return [pow(g, c, p) for c in coeffs]


def verification_key(commitments: list[int], i: int, p: int) -> int:
    """h_i = product_k C_k^(i^k) mod p -- the general-degree form of
    h_i = C0 * C1^i * C2^(i^2) for an arbitrary threshold t."""
    h_i = 1
    power = 1
    for C_k in commitments:
        h_i = (h_i * pow(C_k, power, p)) % p
        power *= i
    return h_i


def elgamal_encrypt(m: int, h: int, p: int, q: int, g: int) -> tuple[int, int, int]:
    """Returns (r, c1, c2) with c1 = g^r, c2 = m * h^r mod p. Caller must
    discard r after use (it's one of the values the founder must erase)."""
    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (m * pow(h, r, p)) % p
    return r, c1, c2


def generate_decryption_share(name_index: int, s_i: int, c1: int, h_i: int,
                               p: int, q: int, g: int) -> dict:
    """Member side: d_i = c1^s_i, plus a proof that the same s_i satisfies
    both h_i = g^s_i and d_i = c1^s_i, without revealing s_i (a two-base
    Chaum-Pedersen / Schnorr proof)."""
    d_i = pow(c1, s_i, p)
    w = secrets.randbelow(q - 1) + 1
    T1 = pow(g, w, p)
    T2 = pow(c1, w, p)
    e = H("dec", name_index, c1, h_i, d_i, T1, T2, q=q)
    z = (w + e * s_i) % q
    return {"d": d_i, "T1": T1, "T2": T2, "e": e, "z": z}


def verify_decryption_share(name_index: int, c1: int, h_i: int, d_i: int,
                             T1: int, T2: int, e: int, z: int, p: int, q: int, g: int) -> bool:
    """Server side: recompute e (Fiat-Shamir binding) and check
    g^z == T1 * h_i^e (mod p) and c1^z == T2 * d_i^e (mod p)."""
    expected_e = H("dec", name_index, c1, h_i, d_i, T1, T2, q=q)
    if e != expected_e:
        return False
    if pow(g, z, p) != (T1 * pow(h_i, e, p)) % p:
        return False
    if pow(c1, z, p) != (T2 * pow(d_i, e, p)) % p:
        return False
    return True


def combine_shares(shares: dict[int, int], q: int, p: int) -> int:
    """D = product of d_i^(lambda_i) mod p over the accepted share set."""
    from .shamir import lagrange_coefficient
    members = list(shares.keys())
    D = 1
    for i in members:
        lam = lagrange_coefficient(i, members, q)
        D = (D * pow(shares[i], lam, p)) % p
    return D


def elgamal_decrypt(c2: int, D: int, p: int) -> int:
    """m = c2 * D^-1 mod p."""
    return (c2 * pow(D, -1, p)) % p


def derive_vault_key(m: int, p: int) -> bytes:
    """HKDF-SHA256 over a fixed-width big-endian encoding of m -> the
    32-byte AES-256-GCM key used to encrypt/decrypt the vault file."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    width = (p.bit_length() + 7) // 8
    ikm = m.to_bytes(width, "big")
    info = b"ICS505|" + GROUP.encode("utf-8") + b"|vault|"
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)