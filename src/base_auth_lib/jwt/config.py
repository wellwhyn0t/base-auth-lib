from __future__ import annotations

from datetime import timedelta
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, SecretStr, field_validator, model_validator

__all__ = ["JWTConfig"]

_MIN_SECRET_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}


class JWTConfig(BaseModel):
    """Настройки JWT для выпуска и проверки токенов.

    Модель только хранит и валидирует значения: окружение не читает и файлы
    не загружает. Приложение создаёт её из своих настроек.

    Секрет хранится в ``SecretStr``: он скрыт в repr, str и JSON-сериализации
    Pydantic. Значение доступно через ``secret.get_secret_value()``.

    Поля:
        secret: HMAC-секрет. Минимальная длина в байтах: 32 для HS256,
            48 для HS384, 64 для HS512.
        issuer: обязательный непустой издатель токена (claim ``iss``).
        audience: обязательный непустой получатель токена (claim ``aud``).
        algorithm: HS256, HS384 или HS512; по умолчанию HS256.
        ttl: время жизни выпускаемого токена; не меньше 1 секунды,
            по умолчанию 15 минут.
        leeway: допустимое расхождение часов при проверке; не отрицательное,
            по умолчанию 0.

    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    secret: SecretStr
    issuer: str
    audience: str
    algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    ttl: timedelta = timedelta(minutes=15)
    leeway: timedelta = timedelta(0)

    @field_validator("issuer", "audience")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("значение не может быть пустым")
        return value

    @field_validator("ttl")
    @classmethod
    def _validate_ttl(cls, value: timedelta) -> timedelta:
        if value < timedelta(seconds=1):
            raise ValueError("ttl должен быть не меньше 1 секунды")
        return value

    @field_validator("leeway")
    @classmethod
    def _validate_leeway(cls, value: timedelta) -> timedelta:
        if value < timedelta(0):
            raise ValueError("leeway не может быть отрицательным")
        return value

    @model_validator(mode="after")
    def _validate_secret_length(self) -> Self:
        secret_bytes = len(self.secret.get_secret_value().encode())
        min_bytes = _MIN_SECRET_BYTES[self.algorithm]
        if secret_bytes < min_bytes:
            raise ValueError(f"секрет для {self.algorithm} должен быть не короче {min_bytes} байт")
        return self
