"""Исключения библиотеки."""

__all__ = ["BaseAuthError", "InvalidToken"]


class BaseAuthError(Exception):
    """Базовое исключение библиотеки."""


class InvalidToken(BaseAuthError):
    """JWT не прошёл проверку подписи или claims."""
