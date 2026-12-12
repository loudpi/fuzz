"""ECDSA on secp256k1, as Bitcoin checks it: verification and public key
recovery, no signing.

P2WPKH spends (BIP-143) and Legacy message signatures carry ECDSA
signatures; BIP-322 checks both. The curve arithmetic is loudpi.fuzz.bip340's.
Names keep the textbook symbols (r, s, z, u1, u2, R, Q) for review against
SEC 1, section 4.1. Not constant time, which is fine: nothing here touches
a secret.
"""

from .. import bip340
from ..bip340 import G, Point, n, p

# The largest DER signature: two 33 byte integers and six bytes of framing.
LARGEST_DER = 72


def public_key(data: bytes) -> Point | None:
    """The point of a SEC 1 public key, 33 bytes compressed or 65 uncompressed."""
    if len(data) == 33 and data[0] in (2, 3):
        point = bip340.lift_x(int.from_bytes(data[1:], "big"))
        if point is None:
            return None
        return point if point[1] & 1 == data[0] & 1 else (point[0], p - point[1])
    if len(data) == 65 and data[0] == 4:
        x, y = int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big")
        on_curve = x < p and y < p and (y * y - x * x * x - 7) % p == 0
        return (x, y) if on_curve else None
    return None


def serialized(point: Point, *, compressed: bool) -> bytes:
    """A point as a SEC 1 public key."""
    x = point[0].to_bytes(32, "big")
    if compressed:
        return bytes([2 + (point[1] & 1)]) + x
    return b"\x04" + x + point[1].to_bytes(32, "big")


def der(signature: bytes) -> tuple[int, int] | None:
    """r and s of a strict DER signature (BIP-66), with no sighash byte; or None."""
    if not 8 <= len(signature) <= LARGEST_DER or signature[0] != 0x30:
        return None
    if signature[1] != len(signature) - 2 or signature[2] != 0x02:
        return None
    r_size = signature[3]
    if r_size == 0 or 4 + r_size + 2 > len(signature):
        return None
    s_at = 4 + r_size
    if signature[s_at] != 0x02:
        return None
    s_size = signature[s_at + 1]
    if s_size == 0 or s_at + 2 + s_size != len(signature):
        return None
    r_bytes, s_bytes = signature[4:s_at], signature[s_at + 2 :]
    for number in (r_bytes, s_bytes):
        if number[0] & 0x80:
            return None
        if len(number) > 1 and number[0] == 0 and not number[1] & 0x80:
            return None
    return int.from_bytes(r_bytes, "big"), int.from_bytes(s_bytes, "big")


def low_s(s: int) -> bool:
    """s is at most half the group order, the one of the two values of s
    each signature has that Bitcoin's LOW_S rule takes (BIP-146)."""
    return s <= n // 2


def verify(digest: bytes, key: Point, r: int, s: int) -> bool:
    """r and s are an ECDSA signature by key of the 32 byte digest."""
    if not (0 < r < n and 0 < s < n):
        return False
    z = int.from_bytes(digest, "big") % n
    w = pow(s, -1, n)
    u1, u2 = z * w % n, r * w % n
    R = bip340.point_add(bip340.point_mul(G, u1), bip340.point_mul(key, u2))
    return R is not None and R[0] % n == r


def recover(digest: bytes, r: int, s: int, recovery_id: int) -> Point | None:
    """The public key whose signature r, s of digest has this recovery id
    (0 to 3), or None (SEC 1, section 4.1.6)."""
    if not (0 < r < n and 0 < s < n and 0 <= recovery_id <= 3):
        return None
    x = r + (recovery_id >> 1) * n
    R = bip340.lift_x(x) if x < p else None
    if R is None:
        return None
    if R[1] & 1 != recovery_id & 1:
        R = (R[0], p - R[1])
    z = int.from_bytes(digest, "big") % n
    r_inverse = pow(r, -1, n)
    sR = bip340.point_mul(R, s)
    zG = bip340.point_mul(G, (n - z) % n)
    Q = bip340.point_mul(bip340.point_add(sR, zG), r_inverse)
    return Q if Q is not None and verify(digest, Q, r, s) else None
