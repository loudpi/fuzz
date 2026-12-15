"""NIP-03 OpenTimestamps proofs of publication event ids, checked against block headers.

read() takes the content of a kind 1040 event, base64 .ots bytes, and the
event id it names, and returns the Proof, or raises ProofError. check() then
holds the Proof to block headers the caller read, and returns the Stamp of
the lowest block that holds it, or why none does. The rules are those of
_timestamps, and these names are its own objects.
"""

from ._timestamps import Attestation, Proof, ProofError, Stamp, check, read

__all__ = ["Attestation", "Proof", "ProofError", "Stamp", "check", "read"]
