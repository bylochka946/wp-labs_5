from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from typing import Optional
from uuid import UUID

from app.database import get_db
from app.models.user import User
from app.utils.jwt import JWTService
from app.common.cache.cache_keys import CacheKeys
from app.common.cache.redis_cache import cache
from app.schemas.auth import UserResponse


class AuthService:
    """Сервис для аутентификации и авторизации"""
    
    @staticmethod
    def get_current_user(
        request: Request,
        db: Session = Depends(get_db)
    ) -> User:
        """
        Получение текущего аутентифицированного пользователя.
        """
        # Извлекаем токен из cookies
        access_token = request.cookies.get("access_token")
        
        if not access_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Cookie"},
            )
        
        # Проверяем валидность токена
        payload = JWTService.verify_access_token(access_token)
        if payload is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": "Cookie"},
            )

        jti = payload.get("jti")
        if not jti:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
                headers={"WWW-Authenticate": "Cookie"},
            )
        
        # Извлекаем ID пользователя
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
                headers={"WWW-Authenticate": "Cookie"},
            )

        # Проверка "активности" access токена в Redis:
        # если ключ удалён — значит доступ отозван (logout) до истечения exp.
        redis_key = CacheKeys.user_access_jti(UUID(user_id), str(jti))
        if not cache.exists(redis_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked",
                headers={"WWW-Authenticate": "Cookie"},
            )
        
        # Находим пользователя в БД
        user = db.query(User).filter(
            User.id == UUID(user_id),
            User.deleted_at.is_(None)  # Исключаем удаленных пользователей
        ).first()
        
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
                headers={"WWW-Authenticate": "Cookie"},
            )
        
        return user

    @staticmethod
    def get_current_user_profile_cached(
        request: Request,
        db: Session = Depends(get_db),
    ) -> UserResponse:
        """
        Возвращает профиль текущего пользователя с кешированием.

        Ключ: wp:users:profile:{userId}
        TTL: CACHE_TTL_DEFAULT
        """
        user = AuthService.get_current_user(request, db)
        key = CacheKeys.user_profile(user.id)

        cached = cache.get_json(key)
        if cached is not None:
            return UserResponse.model_validate(cached)

        payload = UserResponse.model_validate(user).model_dump(mode="json")
        cache.set_json(key, payload, ttl_seconds=cache.get_default_ttl())
        return UserResponse.model_validate(payload)
    
    @staticmethod
    def get_current_user_optional(
        request: Request,
        db: Session = Depends(get_db)
    ) -> Optional[User]:
        """
        Получение текущего пользователя.
        """
        try:
            return AuthService.get_current_user(request, db)
        except HTTPException:
            return None
