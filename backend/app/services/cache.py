"""Optional Redis cache with bounded in-memory TTL fallback."""

import json
import time
from typing import Any

import redis.asyncio as aioredis

from app.core.config import Settings

_MAX_MEMORY_CACHE_ENTRIES = 512
_memory_cache: dict[str, tuple[float, Any]] = {}


def _prune_memory_cache() -> None:
    now = time.monotonic()
    expired = [k for k, (expires_at, _) in _memory_cache.items() if expires_at <= now]
    for key in expired:
        _memory_cache.pop(key, None)
    if len(_memory_cache) >= _MAX_MEMORY_CACHE_ENTRIES:
        oldest_key = min(_memory_cache, key=lambda k: _memory_cache[k][0])
        _memory_cache.pop(oldest_key, None)


async def get_cached_json(key: str, settings: Settings) -> Any | None:
    """Retrieve JSON-serializable cached data from Redis or in-memory fallback."""
    if settings.REDIS_URL:
        client = aioredis.from_url(
            settings.REDIS_URL,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
        )
        try:
            raw = await client.get(key)
            if raw is not None:
                return json.loads(raw)
        except Exception:
            pass
        finally:
            await client.aclose()

    entry = _memory_cache.get(key)
    if entry is None:
        return None
    expires_at, value = entry
    if expires_at <= time.monotonic():
        _memory_cache.pop(key, None)
        return None
    return value


async def set_cached_json(
    key: str, value: Any, *, ttl_seconds: int, settings: Settings
) -> None:
    """Store JSON-serializable data in Redis or bounded in-memory fallback."""
    if settings.REDIS_URL:
        client = aioredis.from_url(
            settings.REDIS_URL,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
        )
        try:
            await client.setex(key, ttl_seconds, json.dumps(value))
            return
        except Exception:
            pass
        finally:
            await client.aclose()

    _prune_memory_cache()
    _memory_cache[key] = (time.monotonic() + ttl_seconds, value)
