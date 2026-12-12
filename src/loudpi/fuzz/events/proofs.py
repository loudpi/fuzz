"""The key proof and the proof of key: NIP-98 kind 27235 events.

A key proof is a kind 27235 over the challenge URL exactly as the
reader issued it, with method POST and empty content; it rides in an Authorization
header and loudpi.fuzz._keyproof checks it. A proof of key is the same
kind over the URL it is for, with the statement as content; it rides in that URL's
?proof= parameter and is never sent to a relay.

This module maps the tag letters u and method of these events, and nothing
else does. It imports nothing of the program that uses it.
"""

from collections.abc import Mapping

from .tags import first, tags_of, values

# NIP-98's HTTP auth kind, which the key proof and the proof of key share.
KIND = 27235  # NIP-98
GET = "GET"
POST = "POST"
U = "u"  # NIP-98
METHOD = "method"  # NIP-98


def proof_template(
    url: str, statement: str, created_at: int = 0, method: str = GET
) -> dict[str, object]:
    """An unsigned kind 27235 over url and method, with statement as content."""
    return {
        "kind": KIND,
        "created_at": created_at,
        "tags": [[U, url], [METHOD, method]],
        "content": statement,
    }


def template(url: str, created_at: int = 0) -> dict[str, object]:
    """An unsigned key proof over the challenge URL."""
    return proof_template(url, "", created_at, POST)


def tags(event: Mapping[str, object]) -> tuple[list[str], list[str]]:
    """The u values and the method values of a key proof, each in order."""
    held = tags_of(event)
    return values(held, U), values(held, METHOD)


def problem(event: Mapping[str, object], url: str, key: str) -> str | None:
    """Why a verified event is no proof that key signed for url, or None."""
    if event["kind"] != KIND:
        return f"a proof is kind {KIND}"
    if event["pubkey"] != key:
        return "the proof is signed by another key"
    held = tags_of(event)
    if first(held, U) != url:
        return "the proof names another URL"
    method = first(held, METHOD)
    if method is not None and method != GET:
        return "the proof names another method"
    return None
