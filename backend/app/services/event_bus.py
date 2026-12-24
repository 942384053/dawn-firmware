from __future__ import annotations

import asyncio
import threading
from collections import defaultdict
from typing import Any


class TaskEventBus:
    """Thread-safe pub/sub bridging background worker threads to async SSE clients."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subscribers: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]]] = defaultdict(list)

    def subscribe(self, task_id: str, loop: asyncio.AbstractEventLoop) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=512)
        with self._lock:
            self._subscribers[task_id].append((loop, q))
        return q

    def unsubscribe(self, task_id: str, q: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            subs = self._subscribers.get(task_id)
            if not subs:
                return
            self._subscribers[task_id] = [(lp, qq) for lp, qq in subs if qq is not q]
            if not self._subscribers[task_id]:
                self._subscribers.pop(task_id, None)

    def publish(self, task_id: str, event_name: str, data: dict[str, Any]) -> None:
        payload = {"event": event_name, "data": data}
        with self._lock:
            subs = list(self._subscribers.get(task_id, []))
        for loop, q in subs:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._safe_put, q, payload)
            except RuntimeError:
                continue

    @staticmethod
    def _safe_put(q: asyncio.Queue[dict[str, Any]], item: dict[str, Any]) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
                q.put_nowait(item)
            except Exception:
                pass


event_bus = TaskEventBus()
