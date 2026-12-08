"""
==============================================================================
MODULE: backend/auth.py
PURPOSE: Security Hardening, Password Hashing, Role-Based Access Control (RBAC),
         and JWT Authentication for the IoT Vulnerability Scanner.
UPGRADE COVERED: #7 Security Hardening & Access Control (FastAPI + Pydantic + JWT)
SIMPLE LOGIC:
  - Stores users in SQLite with salted PBKDF2-SHA256 password hashes (never plaintext).
  - Authenticates users and issues signed JWT (JSON Web Token) bearer tokens.
  - Protects sensitive scanning & alert endpoints using FastAPI dependencies:
      * `admin` role  -> Full access (Live Scans, AI Analysis, Alert Config, History).
      * `analyst` role -> Read-only access (Demo Lab, View History, View Reports).
  - Includes brute-force login rate limiting and strict IP/CIDR validation.
==============================================================================
"""

import os
import time
import hmac
import hashlib
import secrets
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any

import jwt
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator

from backend.database import get_connection, init_db, DEFAULT_DB_PATH

# JWT Configuration (reads from environment variables with safe dev defaults)
JWT_SECRET_KEY = os.environ.get(
    "JWT_SECRET_KEY",
    "iot-scanner-dev-secret-change-in-production-2026"
)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.environ.get("JWT_EXPIRE_MINUTES", "120"))

# Default accounts seeded into SQLite on first launch
DEFAULT_ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "InfoSec@2026!")
DEFAULT_ANALYST_USER = os.environ.get("ANALYST_USERNAME", "analyst")
DEFAULT_ANALYST_PASS = os.environ.get("ANALYST_PASSWORD", "Viewer@2026!")

# Simple in-memory login rate limiter (brute-force protection)
_FAILED_LOGIN_ATTEMPTS: Dict[str, list] = {}
MAX_LOGIN_ATTEMPTS = 10
RATE_LIMIT_WINDOW_SEC = 60

bearer_scheme = HTTPBearer(auto_error=False)


# ============================================================================
# Pydantic Models (Strict Input Validation)
# ============================================================================

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=50)
    password: str = Field(..., min_length=4, max_length=128)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="analyst")
    full_name: str = Field(default="Security Analyst", max_length=80)

    @field_validator("role")
    @classmethod
    def validate_role(cls, value: str) -> str:
        clean = value.strip().lower()
        if clean not in ("admin", "analyst"):
            raise ValueError("Role must be 'admin' or 'analyst'.")
        return clean


class UserPublic(BaseModel):
    username: str
    role: str
    full_name: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserPublic


def validate_ip_or_cidr(value: str) -> str:
    """
    Validates that a target IP or subnet CIDR is syntactically safe.
    Prevents malformed or injected characters from reaching Nmap/ARP commands.
    """
    clean = (value or "").strip()
    if not clean:
        return clean
    try:
        if "/" in clean:
            ipaddress.ip_network(clean, strict=False)
        else:
            ipaddress.ip_address(clean)
        return clean
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address or CIDR subnet: '{clean}'") from exc


# ============================================================================
# Salted PBKDF2-SHA256 Password Hashing
# ============================================================================

def hash_password(password: str) -> str:
    """Hashes a plaintext password using PBKDF2-HMAC-SHA256 with a 16-byte random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a plaintext password against a stored `salt$hash` string."""
    try:
        salt, hex_digest = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
        return hmac.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


# ============================================================================
# SQLite User Management
# ============================================================================

def seed_default_users(db_path: str = DEFAULT_DB_PATH) -> None:
    """Creates default admin and analyst accounts if they do not exist yet."""
    init_db(db_path)
    conn = get_connection(db_path)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    defaults = [
        (DEFAULT_ADMIN_USER, hash_password(DEFAULT_ADMIN_PASS), "admin", "Lead Security Administrator"),
        (DEFAULT_ANALYST_USER, hash_password(DEFAULT_ANALYST_PASS), "analyst", "SOC Viewer / Analyst"),
    ]
    for username, pw_hash, role, full_name in defaults:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, full_name, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, pw_hash, role, full_name, now_str),
            )

    conn.commit()
    conn.close()


def authenticate_user(username: str, password: str, db_path: str = DEFAULT_DB_PATH) -> Optional[UserPublic]:
    """Validates username & password against SQLite users table."""
    seed_default_users(db_path)
    conn = get_connection(db_path)
    row = conn.execute(
        "SELECT username, password_hash, role, full_name FROM users WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    conn.close()

    if not row:
        return None
    if not verify_password(password, row["password_hash"]):
        return None

    return UserPublic(
        username=row["username"],
        role=row["role"],
        full_name=row["full_name"],
    )


def create_user(req: UserCreateRequest, db_path: str = DEFAULT_DB_PATH) -> UserPublic:
    """Creates a new user account in SQLite."""
    seed_default_users(db_path)
    conn = get_connection(db_path)
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (req.username,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail=f"Username '{req.username}' already exists.")

    conn.execute(
        "INSERT INTO users (username, password_hash, role, full_name, created_at) VALUES (?, ?, ?, ?, ?)",
        (
            req.username,
            hash_password(req.password),
            req.role,
            req.full_name,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    conn.close()
    return UserPublic(username=req.username, role=req.role, full_name=req.full_name)


# ============================================================================
# Brute-Force Rate Limiting
# ============================================================================

def check_login_rate_limit(client_ip: str) -> None:
    """Blocks repeated failed login attempts from the same IP address."""
    now = time.time()
    attempts = [t for t in _FAILED_LOGIN_ATTEMPTS.get(client_ip, []) if now - t < RATE_LIMIT_WINDOW_SEC]
    _FAILED_LOGIN_ATTEMPTS[client_ip] = attempts
    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait 60 seconds and try again.",
        )


def record_failed_login(client_ip: str) -> None:
    now = time.time()
    attempts = _FAILED_LOGIN_ATTEMPTS.setdefault(client_ip, [])
    attempts.append(now)


def clear_failed_logins(client_ip: str) -> None:
    _FAILED_LOGIN_ATTEMPTS.pop(client_ip, None)


# ============================================================================
# JWT Token Creation & FastAPI Dependencies
# ============================================================================

def create_access_token(user: UserPublic, expires_minutes: int = JWT_EXPIRE_MINUTES) -> str:
    """Generates a signed HS256 JWT token containing user identity and role."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role,
        "full_name": user.full_name,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> UserPublic:
    """Decodes and validates a JWT token signature and expiration."""
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return UserPublic(
            username=payload["sub"],
            role=payload.get("role", "analyst"),
            full_name=payload.get("full_name", payload["sub"]),
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> UserPublic:
    """FastAPI dependency that enforces a valid Bearer JWT token."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Bearer JWT token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return decode_access_token(credentials.credentials)


def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Optional[UserPublic]:
    """Returns the authenticated user if a valid token was sent, otherwise None."""
    if not credentials or credentials.scheme.lower() != "bearer":
        return None
    return decode_access_token(credentials.credentials)


def require_admin(user: UserPublic = Depends(get_current_user)) -> UserPublic:
    """FastAPI RBAC dependency that restricts endpoint access to 'admin' role."""
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role ('admin') required for this operation.",
        )
    return user
