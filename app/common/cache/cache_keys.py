from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True)
class CachePrefixes:
    """
    Единые префиксы ключей.
    """

    root: str = "wp"

    @property
    def items(self) -> str:
        return f"{self.root}:items"

    @property
    def users(self) -> str:
        return f"{self.root}:users"

    @property
    def auth(self) -> str:
        return f"{self.root}:auth"


PREFIX = CachePrefixes()


class CacheKeys:
    @staticmethod
    def items_list(page: int, limit: int) -> str:
        return f"{PREFIX.items}:list:page:{page}:limit:{limit}"

    @staticmethod
    def items_list_pattern() -> str:
        return f"{PREFIX.items}:list:*"

    @staticmethod
    def item_by_id(item_id: UUID) -> str:
        return f"{PREFIX.items}:item:{item_id}"

    @staticmethod
    def item_by_id_pattern(item_id: UUID) -> str:
        return f"{PREFIX.items}:item:{item_id}"

    @staticmethod
    def user_profile(user_id: UUID) -> str:
        return f"{PREFIX.users}:profile:{user_id}"

    @staticmethod
    def user_access_jti(user_id: UUID, jti: str) -> str:
        return f"{PREFIX.auth}:user:{user_id}:access:jti:{jti}"

    @staticmethod
    def user_access_jti_pattern(user_id: UUID) -> str:
        return f"{PREFIX.auth}:user:{user_id}:access:jti:*"

