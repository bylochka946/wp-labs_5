from sqlalchemy.orm import Session
from sqlalchemy import select, func
from datetime import datetime
from typing import List, Tuple, Optional
from uuid import UUID

from app.common.cache.cache_keys import CacheKeys
from app.common.cache.redis_cache import cache
from app.models.item import Item
from app.schemas.item import ItemCreate, ItemUpdate, PaginationParams, ItemResponse

class ItemService:

    @staticmethod
    def _invalidate_items_cache(item_id: Optional[UUID] = None) -> None:
        """
        Инвалидация кеша items
        """
        # Списки (все страницы/лимиты)
        cache.delete_by_pattern(CacheKeys.items_list_pattern())

        # Конкретный элемент (если ключ используется)
        if item_id is not None:
            cache.delete(CacheKeys.item_by_id(item_id))
    
    @staticmethod
    def create_item(db: Session, item_data: ItemCreate, owner_id: UUID) -> Item:
        """Создание нового элемента с привязкой к владельцу"""
        db_item = Item(
            **item_data.model_dump(),
            owner_id=owner_id
        )
        db.add(db_item)
        db.commit()
        db.refresh(db_item)

        # Важно: после записи инвалидируем кеш
        ItemService._invalidate_items_cache()
        return db_item
    
    @staticmethod
    def get_item_by_id(db: Session, item_id: UUID) -> Optional[Item]:
        """Получение элемента по ID (исключая удалённые)"""
        return db.execute(
            select(Item).where(
                Item.id == item_id,
                Item.deleted_at.is_(None)  # Исключаем удалённые
            )
        ).scalar_one_or_none()

    @staticmethod
    def get_item_by_id_cached(db: Session, item_id: UUID) -> Optional[dict]:
        """
        Получение элемента с кешированием (cache-aside).
        Возвращает dict, чтобы FastAPI мог сериализовать без ORM.
        """
        key = CacheKeys.item_by_id(item_id)
        cached = cache.get_json(key)
        if cached is not None:
            return cached

        item = ItemService.get_item_by_id(db, item_id)
        if item is None:
            return None

        payload = ItemResponse.model_validate(item).model_dump(mode="json")
        cache.set_json(key, payload, ttl_seconds=cache.get_default_ttl())
        return payload
    
    @staticmethod
    def get_items_paginated(
        db: Session, 
        pagination: PaginationParams
    ) -> Tuple[List[Item], int]:
        """
        Получение списка с пагинацией.
        """
        offset = (pagination.page - 1) * pagination.limit
        
        # Запрос с фильтрацией удалённых
        query = select(Item).where(Item.deleted_at.is_(None))
        
        # Получаем общее количество для мета-информации
        total = db.scalar(select(func.count()).select_from(query.subquery()))
        
        # Добавляем пагинацию и выполняем
        items = db.execute(
            query.offset(offset).limit(pagination.limit)
        ).scalars().all()
        
        return items, total

    @staticmethod
    def get_items_paginated_cached(db: Session, pagination: PaginationParams) -> dict:
        """
        Cache-Aside для списка /items.
        """
        key = CacheKeys.items_list(page=pagination.page, limit=pagination.limit)
        cached = cache.get_json(key)
        if cached is not None:
            return cached

        items, total = ItemService.get_items_paginated(db, pagination)
        items_payload = [ItemResponse.model_validate(i).model_dump(mode="json") for i in items]

        # Формат совместим с текущим API (data + meta)
        total_pages = (total + pagination.limit - 1) // pagination.limit if total > 0 else 0
        payload = {
            "data": items_payload,
            "meta": {
                "total": total,
                "page": pagination.page,
                "limit": pagination.limit,
                "totalPages": total_pages,
            },
        }

        cache.set_json(key, payload, ttl_seconds=cache.get_default_ttl())
        return payload
    
    @staticmethod
    def update_item(
        db: Session, 
        item_id: UUID,
        item_data: ItemUpdate,
        full_update: bool = False
    ) -> Optional[Item]:
        """Обновление элемента (полное или частичное)"""
        db_item = ItemService.get_item_by_id(db, item_id)
        if not db_item:
            return None
        
        # Получаем данные для обновления:
        update_data = (
            item_data.model_dump()
            if full_update
            else item_data.model_dump(exclude_unset=True)
        )
        
        # Обновляем только переданные поля
        for field, value in update_data.items():
            if hasattr(db_item, field):
                setattr(db_item, field, value)
        
        db_item.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(db_item)

        ItemService._invalidate_items_cache(item_id=item_id)
        return db_item
    
    @staticmethod
    def soft_delete_item(db: Session, item_id: UUID) -> bool:
        """Мягкое удаление: помечаем запись как удалённую"""
        db_item = ItemService.get_item_by_id(db, item_id)
        if not db_item:
            return False
        
        db_item.mark_as_deleted()
        db.commit()

        ItemService._invalidate_items_cache(item_id=item_id)
        return True
    
    @staticmethod
    def check_ownership(db: Session, item_id: UUID, owner_id: UUID) -> bool:
        """
        Проверка владения элементом.
        """
        db_item = ItemService.get_item_by_id(db, item_id)
        if not db_item:
            return False
        
        return db_item.owner_id == owner_id