from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta

from fastapi import HTTPException, Request

from central.config import RATE_LIMIT_PER_MINUTE


class RateLimiter:
    def __init__(self, limit_per_minute: int = RATE_LIMIT_PER_MINUTE) -> None:
        self.limit_per_minute = limit_per_minute
        self.windows: dict[str, deque] = defaultdict(deque)

    def check(self, request: Request, scope: str) -> None:
        client = request.client.host if request.client else "unknown"
        key = f"{scope}:{client}"
        now = datetime.utcnow()
        window = self.windows[key]
        cutoff = now - timedelta(minutes=1)
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= self.limit_per_minute:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        window.append(now)
