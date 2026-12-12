"""Threshold Schnorr signatures with Feldman verifiable
secret sharing.

MuSig2 (Round 35) needs every signer. Threshold
signatures need only t of n: the secret is split by a
polynomial over the scalar field (Shamir), each share
holder can verify their share against public Feldman
commitments to the polynomial coefficients, and any t
holders produce partial Schnorr signatures that combine
- via Lagrange coefficients at zero - into one ordinary
signature under the group key. Fewer than t shares
reconstruct a wrong key and learn nothing.

This is the dealer-based teaching form (a trusted dealer
creates the polynomial); production FROST replaces the
dealer with a distributed key generation protocol and
adds nonce commitments against Wagner-style attacks.
The share algebra, VSS verification, and partial
signature combination are the real construction.
"""
import hashlib

from frost_dealer.crypto_shim import N, point_add, point_mul


def _eval_poly(coeffs, x):
    result = 0
    for coeff in reversed(coeffs):
        result = (result * x + coeff) % N
    return result


def split_secret(secret: int, threshold: int, count: int,
                 coeffs: list):
    """Returns (shares, commitments): shares are
    (index, value) for index 1..count; commitments are
    coeff_j * G for Feldman verification."""
    if len(coeffs) != threshold - 1:
        raise ValueError("need threshold-1 coefficients")
    poly = [secret % N] + [c % N for c in coeffs]
    shares = [(i, _eval_poly(poly, i))
              for i in range(1, count + 1)]
    commitments = [point_mul(c) for c in poly]
    return shares, commitments


def verify_share(share, commitments) -> bool:
    index, value = share
    lhs = point_mul(value)
    rhs = None
    power = 1
    for commitment in commitments:
        term = point_mul(power, commitment)
        rhs = term if rhs is None else point_add(rhs, term)
        power = power * index % N
    return lhs == rhs


def lagrange_at_zero(indices) -> dict:
    coeffs = {}
    for i in indices:
        num, den = 1, 1
        for j in indices:
            if j == i:
                continue
            num = num * (-j) % N
            den = den * (i - j) % N
        coeffs[i] = num * pow(den, -1, N) % N
    return coeffs


def reconstruct(shares) -> int:
    coeffs = lagrange_at_zero([i for i, _ in shares])
    return sum(coeffs[i] * value
               for i, value in shares) % N


def _challenge(r_point, group_pub, message: bytes) -> int:
    def enc(point):
        x, y = point
        return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")
    digest = hashlib.sha256(
        enc(r_point) + enc(group_pub) + message).digest()
    return int.from_bytes(digest, "big") % N


def threshold_sign(message: bytes, shares: list,
                   nonce_secrets: list, group_pub):
    """Partial signatures from the given share holders,
    combined into (R, s). Nonce secrets are explicit for
    reproducibility; production draws them uniformly and
    commits to them first (FROST)."""
    indices = [i for i, _ in shares]
    lambdas = lagrange_at_zero(indices)
    r_point = None
    for k in nonce_secrets:
        term = point_mul(k)
        r_point = term if r_point is None \
            else point_add(r_point, term)
    e = _challenge(r_point, group_pub, message)
    s_total = 0
    for (index, value), k in zip(shares, nonce_secrets):
        partial = (k + e * lambdas[index] * value) % N
        s_total = (s_total + partial) % N
    return r_point, s_total


def schnorr_verify(message: bytes, group_pub, r_point,
                   s: int) -> bool:
    e = _challenge(r_point, group_pub, message)
    return point_mul(s) == point_add(
        r_point, point_mul(e, group_pub))


def threshold_demo() -> dict:
    secret = 0x7A3E5
    group_pub = point_mul(secret)
    shares, commitments = split_secret(
        secret, threshold=3, count=5,
        coeffs=[0x1111, 0x2222])
    all_shares_valid = all(
        verify_share(share, commitments) for share in shares)
    forged = (shares[0][0], (shares[0][1] + 1) % N)
    forged_rejected = not verify_share(forged, commitments)
    chosen = [shares[0], shares[2], shares[4]]
    reconstructed = reconstruct(chosen)
    r_point, s = threshold_sign(
        b"treasury payment", chosen,
        nonce_secrets=[101, 202, 303], group_pub=group_pub)
    verifies = schnorr_verify(b"treasury payment", group_pub,
                              r_point, s)
    below = reconstruct(shares[:2])
    return {
        "threshold": "3-of-5",
        "all_shares_verify": all_shares_valid,
        "forged_share_rejected": forged_rejected,
        "reconstruction_matches": reconstructed == secret,
        "below_threshold_wrong": below != secret,
        "signature_verifies": verifies,
        "tampered_message_verifies": schnorr_verify(
            b"treasury payment!", group_pub, r_point, s),
    }
