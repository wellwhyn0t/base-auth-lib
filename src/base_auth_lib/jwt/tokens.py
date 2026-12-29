"""Выпуск и проверка JWT на основе PyJWT."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

import jwt
from pydantic import BaseModel, ConfigDict

from base_auth_lib.errors import InvalidToken
from base_auth_lib.jwt.config import JWTConfig

__all__ = ["JWTClaims", "create_jwt_token", "verify_jwt_token"]

_MANAGED_CLAIMS = frozenset({"iss", "aud", "sub", "exp", "iat"})
_INVALID_JWT_MESSAGE = "JWT не прошёл проверку"


class JWTClaims(BaseModel):
    """Проверенные claims JWT.

    Даты возвращаются как timezone-aware ``datetime`` в UTC.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str
    issuer: str
    audience: str
    issued_at: datetime
    expires_at: datetime
    extra_claims: dict[str, object]


def create_jwt_token(
    config: JWTConfig,
    subject: str,
    *,
    extra_claims: Mapping[str, object] | None = None,
) -> str:
    """Выпустить подписанный JWT для *subject*.

    Устанавливает ``sub``, ``iss``, ``aud``, ``iat`` и ``exp`` из *config*.
    Дополнительные claims передаются через *extra_claims*; управляемые claims
    переопределить нельзя.

    Args:
        config: Параметры подписи и claims.
        subject: Непустой идентификатор субъекта.
        extra_claims: Дополнительные JSON-сериализуемые claims.

    Returns:
        Подписанный JWT в compact-формате.

    Raises:
        ValueError: если *subject* пустой или *extra_claims* содержит
            управляемые библиотекой claims.
        TypeError: если *extra_claims* не сериализуется в JSON; ошибка
            возникает в PyJWT и не оборачивается.
    """
    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("subject должен быть непустой строкой")

    claims: dict[str, object] = {}
    if extra_claims is not None:
        claims.update(extra_claims)

    reserved = _MANAGED_CLAIMS.intersection(claims)
    if reserved:
        names = ", ".join(sorted(reserved))
        raise ValueError(f"extra_claims не должен содержать управляемые claims: {names}")

    now = datetime.now(UTC)
    claims.update(
        {
            "sub": subject,
            "iss": config.issuer,
            "aud": config.audience,
            "iat": now,
            "exp": now + config.ttl,
        }
    )
    return jwt.encode(
        claims,
        config.secret.get_secret_value(),
        algorithm=config.algorithm,
    )


def verify_jwt_token(config: JWTConfig, token: str) -> JWTClaims:
    """Проверить подпись и claims JWT.

    Проверяет подпись, ``iss``, ``aud``, ``exp``, ``iat``, наличие
    обязательных claims и (если присутствует) ``nbf``. Алгоритм берётся
    только из *config*, а не из заголовка токена.

    Args:
        config: Параметры проверки.
        token: JWT в compact-формате.

    Returns:
        Проверенные claims.

    Raises:
        InvalidToken: если токен недействителен по любой причине.
    """
    try:
        payload = jwt.decode(
            token,
            config.secret.get_secret_value(),
            algorithms=[config.algorithm],
            audience=config.audience,
            issuer=config.issuer,
            leeway=config.leeway,
            options={
                "require": ["sub", "iss", "aud", "exp", "iat"],
                "strict_aud": True,
                "enforce_minimum_key_length": True,
            },
        )
    except jwt.PyJWTError as exc:
        raise InvalidToken(_INVALID_JWT_MESSAGE) from exc

    subject = payload["sub"]
    issuer = payload["iss"]
    audience = payload["aud"]
    if (
        not isinstance(subject, str)
        or not subject.strip()
        or not isinstance(issuer, str)
        or not isinstance(audience, str)
    ):
        raise InvalidToken(_INVALID_JWT_MESSAGE)

    issued_at = _timestamp_to_datetime(payload["iat"])
    expires_at = _timestamp_to_datetime(payload["exp"])
    extra_claims: dict[str, object] = {
        name: value for name, value in payload.items() if name not in _MANAGED_CLAIMS
    }

    return JWTClaims(
        subject=subject,
        issuer=issuer,
        audience=audience,
        issued_at=issued_at,
        expires_at=expires_at,
        extra_claims=extra_claims,
    )


def _timestamp_to_datetime(value: object) -> datetime:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidToken(_INVALID_JWT_MESSAGE)
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise InvalidToken(_INVALID_JWT_MESSAGE) from exc
