# Copyright (c) Pieter Wuille, Jonas Nick, Tim Ruffing, authors of BIP-340.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""BIP-340 Schnorr verification on secp256k1. Verification only, no signing.

Ported from bip-0340/reference.py in bitcoin/bips at commit
f98774a68c23269d9bfa78c8d9c4671ebf4ceb69, under the BSD-2-Clause license
(BIP-340 offers its code under BSD-2-Clause, MIT or CC0 1.0; this port takes
BSD-2-Clause). The notice above is that license.

Changes from the reference:
1. pubkey_gen and schnorr_sign are removed. loudpi-fuzz holds no secret keys.
2. point_add and point_mul compute in Jacobian coordinates and convert back to
   affine once, which avoids a modular inverse per step.
3. s times G plus (n - e) times P is one point_mul_add.
4. The debug and test vector code is removed. The vectors run in
   tests/test_bip340.py.
4. lift_x keeps the last LIFTED answers, since a program asks about the same
   public keys again and again.

Names keep the BIP's symbols (p, n, G, P, R, r, s, e) for line by line review
against the reference. Points are affine (x, y) tuples, and None is the point
at infinity. Not constant time, which is fine: nothing here touches a secret.
"""

import hashlib
from functools import lru_cache

p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

type Point = tuple[int, int]
type Jacobian = tuple[int, int, int]


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def x(P: Point) -> int:
    return P[0]


def y(P: Point) -> int:
    return P[1]


def has_even_y(P: Point) -> bool:
    return y(P) % 2 == 0


def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, byteorder="big")


def bytes_from_int(x: int) -> bytes:
    return x.to_bytes(32, byteorder="big")


# How many answers lift_x keeps.
LIFTED = 4096


def lift_x(x: int) -> Point | None:
    """The point with x coordinate x and even y, or None if none exists."""
    return _lift_x(x)


@lru_cache(LIFTED)
def _lift_x(x: int) -> Point | None:
    if x >= p:
        return None
    y_sq = (pow(x, 3, p) + 7) % p
    y = pow(y_sq, (p + 1) // 4, p)
    if pow(y, 2, p) != y_sq:
        return None
    return (x, y if y & 1 == 0 else p - y)


# Jacobian (X, Y, Z) stands for the affine point (X / Z^2, Y / Z^3).
# A Z of 0 stands for the point at infinity.
INFINITY: Jacobian = (0, 1, 0)


def to_jacobian(P: Point | None) -> Jacobian:
    return INFINITY if P is None else (P[0], P[1], 1)


def to_affine(J: Jacobian) -> Point | None:
    X, Y, Z = J
    if Z == 0:
        return None
    z_inv = pow(Z, -1, p)
    z_inv2 = z_inv * z_inv % p
    return (X * z_inv2 % p, Y * z_inv2 * z_inv % p)


def jacobian_double(J: Jacobian) -> Jacobian:
    X, Y, Z = J
    if Z == 0 or Y == 0:
        return INFINITY
    Y2 = Y * Y % p
    S = 4 * X * Y2 % p
    M = 3 * X * X % p  # the curve has a = 0
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % p
    Z3 = 2 * Y * Z % p
    return (X3, Y3, Z3)


def jacobian_add(J1: Jacobian, J2: Jacobian) -> Jacobian:
    X1, Y1, Z1 = J1
    X2, Y2, Z2 = J2
    if Z1 == 0:
        return J2
    if Z2 == 0:
        return J1
    Z1Z1 = Z1 * Z1 % p
    Z2Z2 = Z2 * Z2 % p
    U1 = X1 * Z2Z2 % p
    U2 = X2 * Z1Z1 % p
    S1 = Y1 * Z2 * Z2Z2 % p
    S2 = Y2 * Z1 * Z1Z1 % p
    if U1 == U2:
        # Same x: either the same point or its negation.
        return jacobian_double(J1) if S1 == S2 else INFINITY
    H = (U2 - U1) % p
    D = (S2 - S1) % p
    HH = H * H % p
    HHH = H * HH % p
    V = U1 * HH % p
    X3 = (D * D - HHH - 2 * V) % p
    Y3 = (D * (V - X3) - S1 * HHH) % p
    Z3 = H * Z1 * Z2 % p
    return (X3, Y3, Z3)


def point_add(P1: Point | None, P2: Point | None) -> Point | None:
    return to_affine(jacobian_add(to_jacobian(P1), to_jacobian(P2)))


def jacobian_mul(J: Jacobian, n: int) -> Jacobian:
    R = INFINITY
    for i in range(n.bit_length() - 1, -1, -1):
        R = jacobian_double(R)
        if (n >> i) & 1:
            R = jacobian_add(R, J)
    return R


def point_mul(P: Point | None, n: int) -> Point | None:
    return to_affine(jacobian_mul(to_jacobian(P), n))


def naf_digits(k: int) -> list[int]:
    """The width 5 NAF of k, lowest first: digits d[i] whose sum of d[i] * 2^i
    is k, each 0 or odd and from -15 to 15, with at least four 0s after each
    that is not 0."""
    digits = []
    while k:
        d = 0
        if k & 1:
            d = k % 32
            if d > 16:
                d -= 32
        digits.append(d)
        k = (k - d) >> 1
    return digits


def odd_multiples(J: Jacobian) -> list[Jacobian]:
    """1, 3, 5 and so on to 15 times J, as naf_digits asks for them."""
    twice = jacobian_double(J)
    found = [J]
    while len(found) < 8:
        found.append(jacobian_add(found[-1], twice))
    return found


def point_mul_add(P: Point | None, a: int, Q: Point | None, b: int) -> Point | None:
    """a times P plus b times Q, as two point_mul and a point_add give it. One
    pass doubles for both, and adds once in about six bits of each."""
    terms = [(odd_multiples(to_jacobian(T)), naf_digits(k)) for T, k in ((P, a), (Q, b))]
    R = INFINITY
    for i in range(max(len(digits) for _, digits in terms) - 1, -1, -1):
        R = jacobian_double(R)
        for multiples, digits in terms:
            d = digits[i] if i < len(digits) else 0
            if d:
                X, Y, Z = multiples[abs(d) // 2]
                R = jacobian_add(R, (X, Y if d > 0 else p - Y, Z))
    return to_affine(R)


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    """True if sig is a valid BIP-340 signature of msg by the x-only pubkey."""
    if len(pubkey) != 32:
        raise ValueError("The public key must be a 32-byte array.")
    if len(sig) != 64:
        raise ValueError("The signature must be a 64-byte array.")
    P = lift_x(int_from_bytes(pubkey))
    r = int_from_bytes(sig[0:32])
    s = int_from_bytes(sig[32:64])
    if (P is None) or (r >= p) or (s >= n):
        return False
    e = int_from_bytes(tagged_hash("BIP0340/challenge", sig[0:32] + pubkey + msg)) % n
    R = point_mul_add(G, s, P, n - e)
    if (R is None) or (not has_even_y(R)) or (x(R) != r):
        return False
    return True
