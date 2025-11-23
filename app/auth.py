"""
Authentication and authorization helpers for the ImageModify backend.

This module handles password hashing, JWT token creation and
verification. It relies on the python-jose and passlib libraries. In
a production system you might extend this module to support
refresh tokens or additional authentication strategies.
"""

from datetime import datetime, timedelta
from typing import Optional

from jose import JWTError, jwt
import bcrypt
import hashlib 

from .config import settings


# ---------------------------
# Password hashing utilities
# ---------------------------

def _normalize_password_for_bcrypt(password: str) -> bytes:
    """Return a byte string suitable for bcrypt.
    bcrypt has a 72-byte input limit. If password is longer, pre-hash with SHA-256.
    """
    b = password.encode("utf-8")
    if len(b) > 72:
        return hashlib.sha256(b).digest()
    return b


def hash_password(password: str) -> str:
    pw = _normalize_password_for_bcrypt(password)
    hashed = bcrypt.hashpw(pw, bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    pw = _normalize_password_for_bcrypt(plain_password)
    return bcrypt.checkpw(pw, hashed_password.encode("utf-8"))


# ---------------------------
# JWT Token Helpers
# ---------------------------

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT token with expiration."""
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or settings.access_token_expires)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM
    )
    return encoded_jwt


def decode_access_token(token: str) -> Optional[dict]:
    """Decode and validate JWT token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM]
        )
        return payload
    except JWTError:
        return None
