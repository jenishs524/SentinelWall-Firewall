"""
SentinelWall - Authentication & RBAC
JWT-based auth with three roles: admin, operator, viewer.
"""
import os
import sys
import secrets
import logging
from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

logger = logging.getLogger("sentinelwall.auth")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

# In production, set SENTINELWALL_JWT_SECRET in the environment (install.sh
# does this for you). If it's missing, we generate a random one so the app
# still runs -- but every restart then invalidates ALL sessions, and if you
# ever run multiple API workers/replicas they'd each mint incompatible
# tokens. This is loud on purpose: silent fallbacks here are a security trap.
_env_secret = os.environ.get("SENTINELWALL_JWT_SECRET")
if _env_secret:
    JWT_SECRET = _env_secret
else:
    JWT_SECRET = secrets.token_hex(32)
    logger.warning(
        "SENTINELWALL_JWT_SECRET is not set -- using a random secret for this "
        "process only. All logged-in sessions will be invalidated on restart. "
        "Set SENTINELWALL_JWT_SECRET in the environment for a stable secret."
    )
    print(
        "\n⚠️  WARNING: SENTINELWALL_JWT_SECRET not set. Using a throwaway secret "
        "for this run.\n   Generate a real one with:\n"
        "   python3 -c \"import secrets; print(secrets.token_hex(32))\"\n",
        file=sys.stderr,
    )
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 60

ROLE_HIERARCHY = {"viewer": 0, "operator": 1, "admin": 2}


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(username: str, role: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload = {"sub": username, "role": role, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    payload = decode_token(token)
    return {"username": payload["sub"], "role": payload["role"]}


def require_role(min_role: str):
    """Dependency factory: require_role('operator') blocks viewers, allows operator/admin."""
    def checker(user: dict = Depends(get_current_user)) -> dict:
        if ROLE_HIERARCHY.get(user["role"], -1) < ROLE_HIERARCHY[min_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires '{min_role}' role or higher",
            )
        return user
    return checker
