"""The signature checks of a BIP-322 signature, counted: on libsecp256k1 when
the `fast` extra is installed, else on the Python curve code.

Both give the same answer to every input: the Python code, model.ecdsa and
bip340, is the reference the tests hold libsecp256k1 to. Only the curve
arithmetic differs. What a key, a signature or a digest may look like is
decided before either is called.
"""

import importlib
from typing import Any

from .. import bip340
from . import ecdsa


def _library(name: str) -> Any:
    try:
        return importlib.import_module(f"btclib_libsecp256k1.{name}")
    except ImportError:
        return None


DSA, RECOVERY, SSA = _library("dsa"), _library("recovery"), _library("ssa")


class Curve:
    """Signature checks, and how many were made."""

    def __init__(self) -> None:
        self.checks = 0

    def verify(self, digest: bytes, key: bip340.Point, r: int, s: int) -> bool:
        """ecdsa.verify."""
        self.checks += 1
        if not (0 < r < bip340.n and 0 < s < bip340.n):
            return False
        if DSA is None:
            return ecdsa.verify(digest, key, r, s)
        # libsecp256k1 takes the lower of the two s of a signature, and s
        # holds exactly when n - s does.
        compact = r.to_bytes(32, "big") + min(s, bip340.n - s).to_bytes(32, "big")
        public = ecdsa.serialized(key, compressed=True)
        return bool(DSA.verify(digest, public, DSA.to_der(compact)))

    def recover(self, digest: bytes, r: int, s: int, recovery_id: int) -> bip340.Point | None:
        """ecdsa.recover."""
        self.checks += 1
        if not (0 < r < bip340.n and 0 < s < bip340.n and 0 <= recovery_id <= 3):
            return None
        if RECOVERY is None:
            return ecdsa.recover(digest, r, s, recovery_id)
        compact = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        try:
            found = RECOVERY.recover(digest, compact, recovery_id)
        except ValueError:
            return None
        return ecdsa.public_key(found)

    def schnorr(self, digest: bytes, key: bytes, signature: bytes) -> bool:
        """bip340.schnorr_verify of a 32 byte digest."""
        self.checks += 1
        if SSA is None or (len(digest), len(key), len(signature)) != (32, 32, 64):
            return bip340.schnorr_verify(digest, key, signature)
        try:
            return bool(SSA.verify(digest, key, signature))
        except ValueError:
            return False
