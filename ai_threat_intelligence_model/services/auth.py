from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional, Tuple

import bcrypt
import jwt

logger = logging.getLogger(__name__)


AUTH_OK = ""

AUTH_FALLBACK_HEADER = "fallback_header"
AUTH_TOKEN_EXPIRED = "token_expired"
AUTH_INVALID_TOKEN = "invalid_token"
AUTH_USER_MISSING = "user_missing"


def _jwt_secret() -> str:
    raw = (os.getenv("JWT_SECRET") or "").strip()
    if raw:
        return raw
    logger.warning("[auth] WARNING: JWT_SECRET missing; using insecure dev secret")
    return "insecure-dev-jwt-secret-do-not-use-in-production"


def _jwt_expires_hours() -> int:
    raw = (os.getenv("JWT_EXPIRES_HOURS") or "8").strip()
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return 8


def hash_password(password: str) -> str:
    raw = (password or "").encode("utf-8")
    return bcrypt.hashpw(raw, bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    if not password_hash or not str(password_hash).strip():
        return False
    try:
        return bcrypt.checkpw(
            (password or "").encode("utf-8"),
            str(password_hash).encode("ascii"),
        )
    except (ValueError, TypeError):
        return False


def create_access_token(user: Mapping[str, Any]) -> str:
    secret = _jwt_secret()
    hours = _jwt_expires_hours()
    uid = str(user.get("id") or "")
    payload: Dict[str, Any] = {
        "sub": uid,
        "email": str(user.get("email") or ""),
        "role": str(user.get("role") or ""),
        "display_name": str(user.get("display_name") or ""),
        "exp": datetime.now(timezone.utc) + timedelta(hours=hours),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str) -> Dict[str, Any]:
    secret = _jwt_secret()
    return jwt.decode(token, secret, algorithms=["HS256"])


def get_auth_user_from_request(request: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    from services.db import get_default_db

    raw = (request.headers.get("Authorization") or "").strip()
    if not raw:
        return None, AUTH_FALLBACK_HEADER
    parts = raw.split(None, 1)

    if len(parts) == 1 and parts[0].lower() == "bearer":
        return None, AUTH_INVALID_TOKEN

    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None, AUTH_FALLBACK_HEADER
    token = (parts[1] or "").strip()
    if not token:
        return None, AUTH_INVALID_TOKEN
    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError:
        return None, AUTH_TOKEN_EXPIRED
    except jwt.PyJWTError:
        return None, AUTH_INVALID_TOKEN

    uid = str(payload.get("sub") or "")
    if not uid:
        return None, AUTH_INVALID_TOKEN

    db = get_default_db()
    user = db.get_user_by_id(uid)
    if not user:
        return None, AUTH_USER_MISSING
    if not user.get("is_active", True):
        return None, AUTH_USER_MISSING

    email_claim = (payload.get("email") or "").strip().lower()
    email_db = (user.get("email") or "").strip().lower()

    if email_claim and email_db and email_claim != email_db:
        return None, AUTH_INVALID_TOKEN

    return user, AUTH_OK
