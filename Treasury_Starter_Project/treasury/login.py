"""Milestone 1 proof-of-knowledge login (interactive and non-interactive).

Member proves knowledge of its login secret x_M without ever sending it:
  commit:   member picks fresh k, sends R = g^k mod p
  challenge: server sends random e
  response: member sends z = k + e*x_M mod q
  verify:   server checks g^z == R * X_M^e (mod p)
"""
import secrets

from .dhgroup import is_valid_group_element
from .encoding import H


def register_login_secret(p: int, q: int, g: int) -> tuple[int, int]:
    """Choose x_M in [1, q-1] and return (secret x_M, public X_M = g^x_M mod p)."""
    x_M = secrets.randbelow(q - 1) + 1
    X_M = pow(g, x_M, p)
    return x_M, X_M


def generate_commitment(p: int, q: int, g: int) -> tuple[int, int]:
    """Pick a fresh k and return (k, R = g^k mod p). k must never be reused."""
    k = secrets.randbelow(q - 1) + 1
    R = pow(g, k, p)
    return k, R


def generate_challenge(bits: int = 128) -> int:
    """Server's fresh random challenge e."""
    return secrets.randbits(bits)


def compute_response(k: int, x_M: int, e: int, q: int) -> int:
    """z = k + e * x_M mod q."""
    return (k + e * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """Check R and X_M are valid group elements and g^z == R * X_M^e (mod p)."""
    if not is_valid_group_element(R) or not is_valid_group_element(X_M):
        return False
    left = pow(g, z, p)
    right = (R * pow(X_M, e, p)) % p
    return left == right


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int,
                                  p: int, q: int, g: int) -> tuple[int, int]:
    """Member side of the non-interactive login (needed only for bonus
    attack A4): pick fresh k, compute R = g^k, e = H('login', name, X_M, R, N),
    z = k + e*x_M mod q. Returns (R, z)."""
    k, R = generate_commitment(p, q, g)
    e = noninteractive_challenge(name, X_M, R, N, q)
    z = compute_response(k, x_M, e, q)
    return R, z


def noninteractive_challenge(name: str, X_M: int, R: int, N: int, q: int) -> int:
    """e = H('login', name, X_M, R, N) mod q, recomputed identically by both sides."""
    return H("login", name, X_M, R, N, q=q)


def verify_noninteractive_login(R: int, z: int, N: int, name: str, X_M: int,
                                 p: int, q: int, g: int) -> bool:
    """Server side (bonus A4): recompute e, then check g^z == R * X_M^e (mod p).
    Caller is responsible for ensuring each N is accepted only once."""
    if not is_valid_group_element(R) or not is_valid_group_element(X_M):
        return False
    e = noninteractive_challenge(name, X_M, R, N, q)
    left = pow(g, z, p)
    right = (R * pow(X_M, e, p)) % p
    return left == right