"""One event loop per call: fuzz.Client and its adapters stay
sync, and a call that reaches nostr-sdk, whose clients are async only, runs
one asyncio.Runner for the call, its work within the seconds the call has
left. The Runner closes before the call returns, so no loop, thread or task
outlives it and nothing is kept on the Client. Called from a thread with a
running loop, a call refuses, saying to call it through asyncio.to_thread.
uniffi_set_event_loop is never called: it sets one loop for the whole
process.
"""

import asyncio
from collections.abc import Callable, Coroutine
from typing import Any

from ..model.values import OutOfTimeError, RefusedError


def run_call[T](work: Callable[[], Coroutine[Any, Any, T]], timeout: float) -> T:
    """The result of work(), run in a loop of its own within timeout seconds;
    OutOfTimeError past them, RefusedError when a loop is already running on
    this thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        raise RefusedError(
            "a fuzz.Client call is sync: from async code, call it through asyncio.to_thread"
        )

    async def within() -> T:
        async with asyncio.timeout(timeout):
            return await work()

    with asyncio.Runner() as runner:
        try:
            return runner.run(within())
        except TimeoutError:
            raise OutOfTimeError(f"the call ran past its timeout of {timeout:g} s") from None
