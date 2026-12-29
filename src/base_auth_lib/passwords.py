from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

__all__ = [
    "verify_password",
    "hash_password",
]


def hash_password(password: str) -> str:
    """
    Хеширует пароль с помощью argon2
    :param password: Пароль который надо захешировать
    :return: Захешированный пароль
    """
    return PasswordHasher().hash(password=password)


def verify_password(password: str, hashed_password: str) -> bool:
    """
    Проверяет совпадение пароля с хешированным паролем

    :param password: пароль для сверки
    :param hashed_password: хешированный пароль с каким сверять
    :return: True - совпали / False - не совпали
    """
    try:
        PasswordHasher().verify(hashed_password, password)
    except VerifyMismatchError:
        return False
    return True
