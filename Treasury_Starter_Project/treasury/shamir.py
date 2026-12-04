"""Milestone 2 polynomial (Shamir) secret sharing over Z_q.

f(x) = s + a_1 x + a_2 x^2 + ... + a_{t-1} x^{t-1}  (mod q)
Member Mi's share is s_i = f(i). Any t shares determine s via Lagrange
interpolation at x=0; any fewer reveal nothing about s (information-
theoretic hiding, not just computational).
"""
import secrets


def generate_polynomial(t: int, q: int) -> list[int]:
    """Returns [s, a_1, ..., a_{t-1}], t random coefficients in Z_q (s nonzero)."""
    s = secrets.randbelow(q - 1) + 1
    higher = [secrets.randbelow(q) for _ in range(t - 1)]
    return [s] + higher


def evaluate_polynomial(coeffs: list[int], x: int, q: int) -> int:
    """f(x) mod q, coeffs = [c0, c1, c2, ...] meaning c0 + c1*x + c2*x^2 + ..."""
    result = 0
    power = 1
    for c in coeffs:
        result = (result + c * power) % q
        power = (power * x) % q
    return result


def lagrange_coefficient(i: int, members: list[int], q: int) -> int:
    """lambda_i = product over j in members, j != i, of j * (j - i)^-1 mod q.
    This is the Lagrange basis polynomial for x=0 (reconstructing f(0)=s)."""
    coeff = 1
    for j in members:
        if j == i:
            continue
        denom = (j - i) % q
        coeff = (coeff * j % q) * pow(denom, -1, q) % q
    return coeff


def reconstruct_secret(shares: dict[int, int], q: int) -> int:
    """shares: {member_index: s_i}. Returns f(0) = s via Lagrange
    interpolation. Only used for testing -- the real protocol never does
    this; it combines c1^(s_i) values instead so s is never rebuilt."""
    members = list(shares.keys())
    total = 0
    for i in members:
        lam = lagrange_coefficient(i, members, q)
        total = (total + lam * shares[i]) % q
    return total