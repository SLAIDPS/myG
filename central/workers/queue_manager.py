from __future__ import annotations

import asyncio
from dataclasses import dataclass

from central.config import QUEUE_MAXSIZE


@dataclass
class QueueManager:
    rule_queue: asyncio.Queue
    ml_queue: asyncio.Queue
    db_queue: asyncio.Queue

    @classmethod
    def create(cls) -> "QueueManager":
        return cls(
            rule_queue=asyncio.Queue(maxsize=QUEUE_MAXSIZE),
            ml_queue=asyncio.Queue(maxsize=QUEUE_MAXSIZE),
            db_queue=asyncio.Queue(maxsize=QUEUE_MAXSIZE),
        )

    def saturated(self) -> bool:
        return any(
            queue.qsize() >= queue.maxsize
            for queue in (self.rule_queue, self.ml_queue, self.db_queue)
        )

    def snapshot(self) -> dict[str, int]:
        return {
            "rule_queue": self.rule_queue.qsize(),
            "ml_queue": self.ml_queue.qsize(),
            "db_queue": self.db_queue.qsize(),
        }
