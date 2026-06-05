from __future__ import annotations

import json
import logging
import os
from typing import Any, Optional, TypeVar

import redis

T = TypeVar("T")

logger = logging.getLogger(__name__)


class RedisCache:
    """
    Низкоуровневый сервис работы с Redis (Cache layer).
    """

    def __init__(self) -> None:
        self._client: Optional[redis.Redis] = None

    def _get_client(self) -> Optional[redis.Redis]:
        if self._client is not None:
            return self._client

        host = os.getenv("REDIS_HOST")
        port = os.getenv("REDIS_PORT")
        password = os.getenv("REDIS_PASSWORD")

        if not host or not port or not password:
            logger.warning("Redis env vars are not configured; cache disabled.")
            self._client = None
            return None

        try:
            self._client = redis.Redis(
                host=host,
                port=int(port),
                password=password,
                decode_responses=True,  # строки вместо bytes
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
                health_check_interval=30,
            )
            # Проверяем соединение один раз (fail-fast)
            self._client.ping()
            return self._client
        except Exception as e:
            logger.warning(f"Redis is unavailable; cache disabled. Reason: {e}")
            self._client = None
            return None

    def get_json(self, key: str) -> Optional[Any]:
        client = self._get_client()
        if client is None:
            return None
        try:
            raw = client.get(key)
            if raw is None:
                return None
            return json.loads(raw)
        except Exception as e:
            logger.warning(f"Redis GET failed for key={key}. Reason: {e}")
            return None

    def set_json(self, key: str, value: Any, ttl_seconds: int) -> bool:
        client = self._get_client()
        if client is None:
            return False
        try:
            if ttl_seconds <= 0:
                ttl_seconds = self.get_default_ttl()
            payload = json.dumps(value, default=str)
            # Требование: TTL для всех ключей
            return bool(client.set(name=key, value=payload, ex=int(ttl_seconds)))
        except Exception as e:
            logger.warning(f"Redis SET failed for key={key}. Reason: {e}")
            return False

    def set_string(self, key: str, value: str, ttl_seconds: int) -> bool:
        client = self._get_client()
        if client is None:
            return False
        try:
            if ttl_seconds <= 0:
                ttl_seconds = self.get_default_ttl()
            return bool(client.set(name=key, value=value, ex=int(ttl_seconds)))
        except Exception as e:
            logger.warning(f"Redis SET failed for key={key}. Reason: {e}")
            return False

    def exists(self, key: str) -> bool:
        client = self._get_client()
        if client is None:
            return False
        try:
            return bool(client.exists(key))
        except Exception as e:
            logger.warning(f"Redis EXISTS failed for key={key}. Reason: {e}")
            return False

    def delete(self, key: str) -> int:
        client = self._get_client()
        if client is None:
            return 0
        try:
            return int(client.delete(key))
        except Exception as e:
            logger.warning(f"Redis DEL failed for key={key}. Reason: {e}")
            return 0

    def delete_by_pattern(self, pattern: str, batch_size: int = 200) -> int:
        """
        Удаление по паттерну делаем через SCAN, а не KEYS.
        KEYS блокирует Redis на больших наборах ключей, SCAN безопаснее.
        """
        client = self._get_client()
        if client is None:
            return 0

        deleted = 0
        try:
            buffer: list[str] = []
            for key in client.scan_iter(match=pattern, count=batch_size):
                buffer.append(key)
                if len(buffer) >= batch_size:
                    deleted += int(client.delete(*buffer))
                    buffer = []
            if buffer:
                deleted += int(client.delete(*buffer))
            return deleted
        except Exception as e:
            logger.warning(f"Redis delete_by_pattern failed for pattern={pattern}. Reason: {e}")
            return deleted

    @staticmethod
    def get_default_ttl() -> int:
        try:
            return int(os.getenv("CACHE_TTL_DEFAULT", "300"))
        except Exception:
            return 300


# Singleton для использования в сервисах
cache = RedisCache()

