# base-auth-lib

Небольшая библиотека примитивов аутентификации: Argon2id-хэширование паролей и JWT на HS256/HS384/HS512. Требуется Python 3.12+.

## Установка

pip install "base-auth-lib[passwords]" — argon2-cffi  
pip install "base-auth-lib[jwt]" — PyJWT  
pip install "base-auth-lib[standard]" — оба пакета

Pydantic входит в базовую установку. Без extras ни пароли, ни JWT работать не будут: их зависимости не установлены.

Импорт:

```python
from base_auth_lib.errors import BaseAuthError, InvalidToken
from base_auth_lib.jwt import JWTClaims, JWTConfig, create_jwt_token, verify_jwt_token
from base_auth_lib.passwords import hash_password, verify_password
```

## Классы и функции

### Пароли

- `hash_password(password: str) -> str` — хэширует пароль через Argon2id со случайной солью и дефолтными параметрами argon2-cffi. Возвращает encoded-hash. Политику паролей, обрезку и нормализацию библиотека не делает. Ошибка хэширования — `argon2.exceptions.HashingError`.
- `verify_password(password: str, hashed_password: str) -> bool` — `True`/`False`; сохранённый хэш не изменяется и не перехэшируется. Повреждённый хэш — `argon2.exceptions.InvalidHashError`, прочие ошибки проверки — `argon2.exceptions.VerificationError`.
- Настройки Argon2 не конфигурируются; rehash при смене параметров не выполняется.

### JWT

- `JWTConfig` — Pydantic-модель (`frozen=True`, `extra="forbid"`):
  - `secret: SecretStr` — HMAC-секрет, скрыт в repr/JSON. Минимум 32/48/64 байта для HS256/HS384/HS512.
  - `issuer: str`, `audience: str` — обязательные непустые.
  - `algorithm` — `HS256` (по умолчанию), `HS384` или `HS512`.
  - `ttl` — время жизни выпускаемого токена, по умолчанию 15 минут, минимум 1 секунда.
  - `leeway` — допустимое расхождение часов при проверке, по умолчанию 0, не может быть отрицательным.
  - Модель не читает окружение; конфиг создаёт приложение.
- `create_jwt_token(config, subject, *, extra_claims=None) -> str` — выпускает JWT с `sub`, `iss`, `aud`, `iat`, `exp`. `extra_claims` — JSON-сериализуемые дополнительные claims; переопределять `iss`, `aud`, `sub`, `exp`, `iat` нельзя. Пустой `subject` — `ValueError`.
- `JWTClaims` — Pydantic-модель с полями `subject`, `issuer`, `audience`, `issued_at`, `expires_at` (UTC) и `extra_claims`.
- `verify_jwt_token(config, token) -> JWTClaims` — проверяет подпись, алгоритм только из конфига, `iss`, `aud`, `exp`, `iat`, обязательные claims и `nbf`, если он есть. Любая ошибка проверки — `InvalidToken` (исходная ошибка PyJWT в `__cause__`).

### Ошибки

- `BaseAuthError` — базовое исключение библиотеки.
- `InvalidToken(BaseAuthError)` — JWT не прошёл проверку подписи или claims.

## Ограничения

- Только примитивы: нет пользователей, БД, сессий, refresh-токенов, отзыва и ротации.
- JWT только с HMAC-секретом: без асимметрии, JWKS и ротации ключей.
- Библиотека не читает env, не настраивает Pydantic Settings и не загружает файлы.
- Пароли: без настройки параметров Argon2 и без автоматического rehash.
