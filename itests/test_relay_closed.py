"""How a call of relays.py ends its client and listen(), with a client whose
shutdown hangs or fails, which no relay makes nostr-sdk do on demand."""

import asyncio
import time
import unittest
from typing import cast

from nostr_sdk import Client

from loudpi.fuzz.adapters import relays


class Ends:
    """What closed() needs of a client."""

    def __init__(self, how: str) -> None:
        self.how = how
        self.gone = asyncio.Event()

    async def shutdown(self) -> None:
        if self.how == "hangs":
            await asyncio.Event().wait()
        if self.how == "fails":
            raise OSError("shutdown failed")
        self.gone.set()


class Closed(unittest.TestCase):
    def close(self, how: str) -> tuple[asyncio.Task[None], float]:
        async def run() -> tuple[asyncio.Task[None], float]:
            client = Ends(how)
            listener = asyncio.ensure_future(client.gone.wait())
            task = cast("asyncio.Task[None]", listener)
            began = time.monotonic()
            try:
                await relays.closed(cast(Client, client), task)
            except OSError:
                pass
            return task, time.monotonic() - began

        return asyncio.run(run())

    def test_listen_ends_by_itself_after_the_shutdown(self) -> None:
        listener, took = self.close("ends")
        self.assertFalse(listener.cancelled())
        self.assertLess(took, relays.ENDING / 2)

    def test_a_shutdown_that_hangs_or_fails_leaves_listen_cancelled(self) -> None:
        for how, least, most in (("hangs", 1.0, 1.5), ("fails", 0.0, 0.5)):
            with self.subTest(how):
                listener, took = self.close(how)
                self.assertTrue(listener.cancelled())
                self.assertGreaterEqual(took, least * relays.ENDING)
                self.assertLess(took, most * relays.ENDING)

    def test_a_call_out_of_time_is_not_held(self) -> None:
        async def run() -> float:
            client = Ends("hangs")
            listener = asyncio.ensure_future(client.gone.wait())
            began = time.monotonic()
            with self.assertRaises(TimeoutError):
                async with asyncio.timeout(0.1):
                    await relays.closed(cast(Client, client), cast("asyncio.Task[None]", listener))
            self.assertTrue(listener.cancelled())
            return time.monotonic() - began

        self.assertLess(asyncio.run(run()), 0.5)


if __name__ == "__main__":
    unittest.main()
