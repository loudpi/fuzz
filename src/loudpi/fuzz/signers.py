"""The Signer adapters: what signs Nostr events for a caller. The library signs
only through a Signer the caller passes in per call, and keeps none.

- NsecSigner(nsec): the caller's own secret key, as an nsec or hex, on every
  network. The key: the caller's own · in their process, inside nostr-sdk's
  Keys, for as long as they keep the NsecSigner · read by that process
  alone; the library never writes it anywhere. from_ncryptsec(text,
  password) reads a NIP-49 ncryptsec the caller read from their own file.
- BunkerSigner(uri): NIP-46, through nostr-sdk's NostrConnect. The key: the
  caller's own · on their signer, a phone or another machine · read by that
  signer alone. The process holds a connection key nostr-sdk makes for the
  run, which signs nothing but the bunker requests. It asks the key once
  when made; each sign() runs NostrConnect in a loop of its own for the call.
  The URI's secret is never shown.

Each repr shows the public key alone, copy gives the same object and pickle
refuses (adapters._held). nostr-sdk 0.45.2 writes an event id over its own
serialization, which escapes a control character outside NIP-01's seven
differently, so an event whose content holds one signs with an id
Client.send refuses (events/nip01.py).
"""

import datetime
import json
import time
from collections.abc import Callable, Mapping
from typing import cast
from urllib.parse import parse_qs, urlsplit

from nostr_sdk import (
    EncryptedSecretKey,
    Event,
    Keys,
    NostrConnect,
    NostrConnectUri,
    NostrSdkError,
    RelayOptions,
    UnsignedEvent,
)

from .adapters import outbound
from .adapters._held import KeyHolder
from .adapters._loop import run_call
from .adapters._pinned import Pins, limits
from .model.values import Key, RefusedError
from .network import relay_url


def unsigned_event(unsigned: Mapping[str, object]) -> UnsignedEvent:
    try:
        return UnsignedEvent.from_json(json.dumps(dict(unsigned)))
    except NostrSdkError:
        raise RefusedError("not a NIP-01 unsigned event") from None


def as_dict(event: Event) -> dict[str, object]:
    found: dict[str, object] = json.loads(event.as_json())
    return found


class NsecSigner(KeyHolder):
    """Signs Nostr events with the caller's own secret key."""

    def __init__(self, nsec: str) -> None:
        try:
            keys = Keys.parse(nsec)
        except NostrSdkError:
            raise RefusedError("NsecSigner: not an nsec or a secret key in hex") from None
        self._keys = keys
        self._key = Key(keys.public_key().to_hex())

    @classmethod
    def from_ncryptsec(cls, text: str, password: str) -> NsecSigner:
        """The signer of a NIP-49 ncryptsec, decrypted with password."""
        try:
            secret = EncryptedSecretKey.from_bech32(text).decrypt(password)
        except NostrSdkError:
            raise RefusedError("NsecSigner: the ncryptsec does not decrypt so") from None
        signer = cls.__new__(cls)
        signer._keys = Keys(secret)
        signer._key = Key(signer._keys.public_key().to_hex())
        return signer

    @property
    def key(self) -> Key:
        return self._key

    def sign(self, unsigned: Mapping[str, object]) -> dict[str, object]:
        return as_dict(unsigned_event(unsigned).sign(self._keys))

    def __repr__(self) -> str:
        return f"NsecSigner(key={self._key})"


def guarded(uri: str, loopback: bool, until: float) -> Pins:
    """Every relay a bunker URI names passes the host guard, as the client's
    relays do, before nostr-sdk connects to any; RefusedError names none of
    them, nor the URI's secret. Loopback relays pass only with loopback. The
    Pins hold their checked addresses, which the connection goes to."""
    relays = parse_qs(urlsplit(uri).query).get("relay", [])
    if not relays:
        raise RefusedError("BunkerSigner: the bunker URI names no relay")
    pins = Pins()
    for given in relays:
        normal = relay_url(given)
        try:
            if normal is None:
                raise RefusedError("not a relay URL")
            pins.pin(outbound.guard(normal, outbound.RELAY_SCHEMES, loopback, until))
        except RefusedError, outbound.OutOfTimeError:
            raise RefusedError("BunkerSigner: a relay of the bunker URI is refused") from None
    return pins


class BunkerSigner(KeyHolder):
    """Signs Nostr events through the caller's NIP-46 bunker."""

    def __init__(self, uri: str, *, timeout: float = 30.0, loopback: bool = False) -> None:
        try:
            self._uri = NostrConnectUri.parse(uri)
        except NostrSdkError:
            raise RefusedError("BunkerSigner: not a bunker URI") from None
        self._relays = guarded(uri, loopback, time.monotonic() + timeout)
        # The connection key: made for the run, it signs only the requests.
        self._app = Keys.generate()
        self.timeout = timeout

        async def ask() -> str | None:
            async with self._relays as pins:
                found = await self._connect(pins).get_public_key_async()
            return None if found is None else found.to_hex()

        key = run_call(ask, timeout)
        if key is None:
            raise RefusedError("BunkerSigner: the bunker gave no key")
        self._key = Key(key)

    def _connect(self, pins: Pins) -> NostrConnect:
        # nostr-sdk's reconnect stays on, unlike in adapters/relays.py: the
        # bunker's owner may take a while to approve, and a relay that drops
        # meanwhile must not fail the call. NostrConnect has no shutdown, so
        # one of its relay connections may outlive the call.
        options = (
            cast(Callable[[], RelayOptions], RelayOptions)().proxy(pins.proxy()).limits(limits())
        )
        return NostrConnect(self._uri, self._app, datetime.timedelta(seconds=self.timeout), options)

    @property
    def key(self) -> Key:
        return self._key

    def sign(self, unsigned: Mapping[str, object]) -> dict[str, object]:
        event = unsigned_event(unsigned)

        async def signed() -> Event | None:
            async with self._relays as pins:
                return await self._connect(pins).sign_event_async(event)

        found = run_call(signed, self.timeout)
        if found is None:
            raise RefusedError("BunkerSigner: the bunker signed nothing")
        return as_dict(found)

    def __repr__(self) -> str:
        return f"BunkerSigner(key={self._key})"
