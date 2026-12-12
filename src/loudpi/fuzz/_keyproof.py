"""A key proof answers one challenge, once.

A reader issues a challenge, 16 bytes from secrets as 32 hex characters,
inside a challenge URL that names what the proof is for. The holder
of a key signs a NIP-98 event over that URL with method POST and sends it
back in an Authorization header. check() runs steps 1 to 10 of the key proof
check; the first step that gives an outcome ends it, and on a failed
check the reader answers 401 (98.md:48).

Challenges holds the live challenges in memory under one lock, so steps 8 to
10 read and end a challenge in one step, and two requests that carry the
same proof at once get valid once. An unknown, ended or expired
challenge gives the same outcome, so nothing is kept after a challenge ends:
there is no store of seen ids. A restart loses the live challenges, and a
proof in flight then gets no-challenge.

The live challenges are the reader's working state, and the reader names
how many it holds: Challenges takes the cap and sets none. The lifetime is
the Fuzz text's, 300 seconds, and no reader changes it.

The check reads only the request, now and the live challenges, never the
program that signed. It imports nothing of the program that uses it.

A proof of key is the same kind over the URL it is for, with a `u` tag,
a `method` tag and the statement as content. It is never sent to a relay:
it rides in that URL's ?proof= parameter and check_proof() reads it. events/proofs.py
writes both events and reads their tags.
"""

import base64
import binascii
import json
import secrets
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from .events import nip01, proofs
from .events.nip01 import JsonObject
from .events.proofs import GET, KIND, POST, proof_template, template
from .model.values import RefusedError

__all__ = ["GET", "KIND", "POST", "proof_template", "template"]
# A challenge: 16 bytes, 32 hex characters.
CHALLENGE_BYTES = 16
# Seconds a challenge stays live: time to open a signer and approve. The
# Fuzz text fixes it (key proof check, note on step 8).
LIFETIME = 300
# Seconds created_at may differ from now, the window NIP-98 suggests (98.md:42).
WINDOW = 60
# Bytes of an Authorization header the check decodes. A key proof is under 1 KiB.
MAX_AUTHORIZATION = 8 * 1024
SCHEME = "nostr"
PARAMETER = "c"

VALID = "valid"
BAD_EVENT = "bad-event"
BAD_TIME = "bad-time"
BAD_URL = "bad-url"
BAD_METHOD = "bad-method"
NO_CHALLENGE = "no-challenge"
OUTCOMES = (VALID, BAD_EVENT, BAD_TIME, BAD_URL, BAD_METHOD, NO_CHALLENGE)


@dataclass(frozen=True)
class Challenge:
    c: str
    # The challenge URL exactly as issued, with c in its query.
    url: str
    issued_at: int


@dataclass(frozen=True)
class ProofRequest:
    method: str
    # The absolute request URL with its query.
    url: str
    authorization: str | None


@dataclass(frozen=True)
class Outcome:
    outcome: str
    # The event's pubkey on valid, else None.
    key: str | None = None


def challenge_url(url: str, params: list[tuple[str, str]], c: str) -> str:
    """The challenge URL: the URL the challenge names, then params and c last
    in its query."""
    return f"{url}?{urllib.parse.urlencode([*params, (PARAMETER, c)])}"


class Challenges:
    """The live challenges of one reader, safe across threads.

    cap is how many the reader holds at once; past it, issuing drops the
    oldest, which then gives no-challenge, never valid.
    """

    def __init__(self, cap: int):
        self.cap = cap
        self._lock = threading.Lock()
        self._live: dict[str, Challenge] = {}

    def issue(self, url_for: Callable[[str], str], now: int) -> Challenge:
        """A new live challenge from a secure random source, its URL from url_for(c)."""
        c = secrets.token_hex(CHALLENGE_BYTES)
        challenge = Challenge(c, url_for(c), now)
        self.add(challenge, now)
        return challenge

    def add(self, challenge: Challenge, now: int) -> None:
        """Hold challenge as live, dropping the oldest past the cap."""
        with self._lock:
            self._expire(now)
            while len(self._live) >= self.cap:
                del self._live[next(iter(self._live))]
            self._live[challenge.c] = challenge

    def live(self, now: int) -> list[Challenge]:
        """The challenges live at now, oldest issued first."""
        with self._lock:
            self._expire(now)
            return list(self._live.values())

    def end(self, c: str, url: str, now: int) -> str:
        """Steps 8 to 10 in one step: no-challenge, bad-url, or valid and c ends."""
        with self._lock:
            self._expire(now)
            held = self._live.get(c)
            if held is None:
                return NO_CHALLENGE
            if held.url != url:
                return BAD_URL
            del self._live[c]
            return VALID

    def _expire(self, now: int) -> None:
        ended = [c for c, held in self._live.items() if now - held.issued_at >= LIFETIME]
        for c in ended:
            del self._live[c]


def decode(authorization: str | None) -> JsonObject | None:
    """The JSON object in a NIP-98 Authorization header (98.md:54), or None.

    The scheme is Nostr in any case (RFC 7235), and the token standard base64
    with or without padding, as in the example of 98.md. NIP-98 defines no
    base64url, so a url-safe token does not decode.
    """
    if not authorization or len(authorization) > MAX_AUTHORIZATION:
        return None
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.lower() != SCHEME:
        return None
    token = token.strip()
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        event = json.loads(raw.decode("utf-8"))
    except binascii.Error, UnicodeDecodeError, ValueError, RecursionError:
        return None
    return event if isinstance(event, dict) else None


def challenges_in(url: str) -> list[str]:
    """The values of every c parameter in url's query, in order."""
    query = urllib.parse.urlsplit(url).query
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    return [value for name, value in pairs if name == PARAMETER]


def check(request: ProofRequest, now: int, challenges: Challenges) -> Outcome:
    """The key proof check, steps 1 to 10. Only valid ends a challenge."""
    event = decode(request.authorization)
    if event is None or nip01.problem(event) is not None:
        return Outcome(BAD_EVENT)
    if event["kind"] != KIND:
        return Outcome(BAD_EVENT)
    if abs(event["created_at"] - now) > WINDOW:
        return Outcome(BAD_TIME)
    urls, methods = proofs.tags(event)
    if urls != [request.url]:
        return Outcome(BAD_URL)
    if request.method != POST or methods != [POST]:
        return Outcome(BAD_METHOD)
    found = challenges_in(request.url)
    if len(found) != 1:
        return Outcome(NO_CHALLENGE)
    outcome = challenges.end(found[0], request.url, now)
    return Outcome(outcome, event["pubkey"] if outcome == VALID else None)


def decode_proof(text: str) -> JsonObject:
    """The event in ?proof=: JSON, or JSON in base64url. Raises ValueError."""
    text = text.strip()
    if not text.startswith("{"):
        try:
            text = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as error:
            raise RefusedError("the proof is neither JSON nor base64url JSON") from error
    try:
        event = json.loads(text)
    except ValueError as error:
        raise RefusedError("the proof is not JSON") from error
    if not isinstance(event, dict):
        raise RefusedError("the proof is not one event")
    return event


def check_proof(text: str, url: str, key: str) -> tuple[JsonObject | None, str | None]:
    """The proof event and None when it holds, else None and why not.

    It holds when the event verifies (NIP-01), is kind 27235, is signed by
    key and names url in its u tag.
    """
    try:
        event = decode_proof(text)
    except ValueError as error:
        return None, f"{error}"
    problem = nip01.problem(event)
    if problem is not None:
        return None, f"the proof fails NIP-01 checks: {problem}"
    problem = proofs.problem(event, url, key)
    if problem is not None:
        return None, problem
    return event, None
