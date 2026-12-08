"""Centralized SIEM emulation: bounded asynchronous shipping before correlation."""
import asyncio
from contextlib import aclosing
import time


class DelayedSource:
    def __init__(self, source, delay=60, capacity=250000, *, clock=None, sleep=None):
        if delay < 60:
            raise ValueError("SIEM emulation requires at least 60 seconds of shipping delay")
        self.source, self.delay, self.capacity = source, delay, capacity
        self.clock, self.sleep = clock or time.monotonic, sleep or asyncio.sleep
        self.stats = {"received": 0, "shipped": 0, "shipping_dropped": 0, "pending": 0,
            "minimum_observed_shipping_seconds": None}

    async def events(self):
        queue = asyncio.Queue(self.capacity)
        async def pump():
            async with aclosing(self.source.events()) as stream:
                async for event in stream:
                    self.stats["received"] += 1
                    try:
                        queue.put_nowait((self.clock() + self.delay, event))
                    except asyncio.QueueFull:
                        self.stats["shipping_dropped"] += 1
            await queue.put(None)
        task = asyncio.create_task(pump())
        try:
            while True:
                # Surface reader failures promptly instead of hanging on an empty queue.
                try:
                    item = await asyncio.wait_for(queue.get(), .25)
                except asyncio.TimeoutError:
                    if task.done():
                        await task
                    continue
                if item is None:
                    await task
                    return
                due, event = item
                while due > self.clock():
                    await self.sleep(min(.25, due - self.clock()))
                    if task.done():
                        await task
                self.stats["shipped"] += 1
                elapsed = self.clock() - due + self.delay
                previous = self.stats["minimum_observed_shipping_seconds"]
                self.stats["minimum_observed_shipping_seconds"] = min(previous, elapsed) if previous is not None else elapsed
                self.stats["pending"] = queue.qsize()
                yield event
        finally:
            self.stats["pending"] = queue.qsize()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
