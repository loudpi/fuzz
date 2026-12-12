"""The rules every adapter that holds or reaches a key follows: its repr shows
the public key alone; copy and deepcopy give the same object; pickle refuses.
The reason written down is the crash, not a habit: a deepcopy of a nostr-sdk
Keys aborts Python."""

from typing import Any, NoReturn, Self


class KeyHolder:
    """A base for the Signer and Wallet adapters."""

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        return self

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"a {type(self).__name__} is not pickled: it holds or reaches a key")

    def __getstate__(self) -> NoReturn:
        raise TypeError(f"a {type(self).__name__} is not pickled: it holds or reaches a key")
