"""Authentication, scrypt password hashing, RBAC, scoped API keys, and login rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import SiemConfig
from .storage import SiemStore

SESSION_COOKIE_NAME = "siem_session"
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,40}$")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"read"},
    "analyst": {"read", "triage", "ingest"},
    "admin": {"read", "triage", "ingest", "admin"},
}

SCOPE_PERMISSIONS: dict[str, set[str]] = {
    "read": {"read"},
    "ingest": {"ingest"},
    "admin": {"read", "triage", "ingest", "admin"},
}


def validate_username(username: str) -> str:
    clean = (username or "").strip()
    if not _USERNAME_RE.match(clean):
        raise ValueError("Username must be 3-40 characters using letters, digits, '.', '_' or '-'")
    return clean


def validate_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if len(password) > 256:
        raise ValueError("Password exceeds maximum length (256 characters)")
    return password


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = stored.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_secret_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_session_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_secret_token(raw)


def generate_api_key() -> tuple[str, str, str]:
    raw = f"msiem_{secrets.token_urlsafe(24)}"
    prefix = raw[:14]
    return raw, prefix, hash_secret_token(raw)


@dataclass
class Principal:
    auth_type: str  # session | api_key | legacy_api_key
    actor: str
    role: str
    permissions: set[str]
    user_id: int | None = None
    scopes: list[str] | None = None

    def has_permission(self, perm: str) -> bool:
        return perm in self.permissions

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "auth_type": self.auth_type,
            "username": self.actor,
            "role": self.role,
            "permissions": sorted(self.permissions),
            "scopes": self.scopes,
        }


class LoginRateLimiter:
    """Thread-safe sliding-window login failure limiter per client IP."""

    def __init__(self, max_attempts: int = 8, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def is_blocked(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._failures.get(key)
            if not dq:
                return False
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq) >= self.max_attempts

    def record_failure(self, key: str) -> int:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._failures[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class AuthManager:
    """Coordinates user authentication, RBAC sessions, scoped API keys, and audit trail."""

    def __init__(self, config: SiemConfig, store: SiemStore) -> None:
        self.config = config
        self.store = store
        self.rate_limiter = LoginRateLimiter(
            max_attempts=config.login_max_attempts,
            window_seconds=config.login_window_seconds,
        )
        self._bootstrap_admin_if_configured()

    def _bootstrap_admin_if_configured(self) -> None:
        if self.store.count_users() > 0:
            return
        if self.config.admin_bootstrap_user and self.config.admin_bootstrap_password:
            username = validate_username(self.config.admin_bootstrap_user)
            password = validate_password(self.config.admin_bootstrap_password)
            self.store.create_user(username, hash_password(password), "admin")
            self.store.append_audit_log(
                actor="system",
                actor_ip="127.0.0.1",
                action="setup.admin_bootstrapped",
                target=username,
                details={"source": "env"},
            )

    def needs_setup(self) -> bool:
        return self.store.count_users() == 0

    def setup_first_admin(self, username: str, password: str, client_ip: str | None) -> tuple[dict[str, Any], str]:
        if not self.needs_setup():
            raise PermissionError("Initial setup has already been completed")
        clean_user = validate_username(username)
        clean_pass = validate_password(password)
        user = self.store.create_user(clean_user, hash_password(clean_pass), "admin")
        token = self._issue_session(int(user["id"]), client_ip)
        self.store.append_audit_log(
            actor=clean_user,
            actor_ip=client_ip,
            action="setup.admin_created",
            target=clean_user,
            details={"role": "admin"},
        )
        return user, token

    def login(self, username: str, password: str, client_ip: str | None) -> tuple[dict[str, Any], str]:
        ip_key = client_ip or "unknown"
        if self.rate_limiter.is_blocked(ip_key):
            self.store.append_audit_log(
                actor=username or "unknown",
                actor_ip=client_ip,
                action="auth.login_rate_limited",
                target=username or "unknown",
            )
            raise RuntimeError("Too many failed login attempts. Please wait and try again.")

        user = self.store.get_user_by_username(username, include_secret=True)
        if not user or not user["is_active"] or not verify_password(password, user["password_hash"]):
            self.rate_limiter.record_failure(ip_key)
            self.store.append_audit_log(
                actor=username or "unknown",
                actor_ip=client_ip,
                action="auth.login_failed",
                target=username or "unknown",
            )
            raise PermissionError("Invalid username or password")

        self.rate_limiter.reset(ip_key)
        token = self._issue_session(int(user["id"]), client_ip)
        public_user = {k: v for k, v in user.items() if k != "password_hash"}
        self.store.append_audit_log(
            actor=public_user["username"],
            actor_ip=client_ip,
            action="auth.login_success",
            target=public_user["username"],
            details={"role": public_user["role"]},
        )
        return public_user, token

    def logout(self, session_token: str | None, actor: str, client_ip: str | None) -> None:
        if session_token:
            self.store.delete_session(hash_secret_token(session_token))
        self.store.append_audit_log(
            actor=actor,
            actor_ip=client_ip,
            action="auth.logout",
            target=actor,
        )

    def authenticate_session(self, token: str | None) -> Principal | None:
        if not token:
            return None
        user = self.store.get_session_user(hash_secret_token(token))
        if not user:
            return None
        perms = set(ROLE_PERMISSIONS.get(user["role"], set()))
        return Principal(
            auth_type="session",
            actor=user["username"],
            role=user["role"],
            permissions=perms,
            user_id=int(user["id"]),
        )

    def authenticate_api_key(self, raw_key: str | None) -> Principal | None:
        if not raw_key:
            return None
        # Optional legacy SIEM_API_KEY env token (admin scope)
        if self.config.api_key and hmac.compare_digest(raw_key, self.config.api_key):
            return Principal(
                auth_type="legacy_api_key",
                actor="env:SIEM_API_KEY",
                role="admin",
                permissions=set(ROLE_PERMISSIONS["admin"]),
                scopes=["admin"],
            )
        rec = self.store.lookup_api_key(hash_secret_token(raw_key))
        if not rec:
            return None
        perms: set[str] = set()
        for sc in rec["scopes"]:
            perms.update(SCOPE_PERMISSIONS.get(sc, set()))
        role = "admin" if "admin" in perms else ("viewer" if "read" in perms else "ingest")
        return Principal(
            auth_type="api_key",
            actor=f"key:{rec['key_prefix']}",
            role=role,
            permissions=perms,
            scopes=rec["scopes"],
        )

    def create_user(self, *, username: str, password: str, role: str, actor: str, actor_ip: str | None) -> dict[str, Any]:
        clean_user = validate_username(username)
        clean_pass = validate_password(password)
        user = self.store.create_user(clean_user, hash_password(clean_pass), role)
        self.store.append_audit_log(
            actor=actor,
            actor_ip=actor_ip,
            action="user.created",
            target=clean_user,
            details={"role": role},
        )
        return user

    def update_user(
        self,
        *,
        user_id: int,
        role: str | None,
        is_active: bool | None,
        password: str | None,
        actor: str,
        actor_ip: str | None,
    ) -> dict[str, Any]:
        target = self.store.get_user_by_id(user_id)
        if not target:
            raise LookupError("User not found")
        removing_admin = (
            target["role"] == "admin"
            and target["is_active"]
            and ((role is not None and role != "admin") or is_active is False)
        )
        if removing_admin and self.store.count_active_admins() <= 1:
            raise ValueError("Cannot demote or disable the last active admin")
        pw_hash = hash_password(validate_password(password)) if password else None
        updated = self.store.update_user(user_id, role=role, is_active=is_active, password_hash=pw_hash)
        assert updated is not None
        self.store.append_audit_log(
            actor=actor,
            actor_ip=actor_ip,
            action="user.updated",
            target=updated["username"],
            details={"role": updated["role"], "is_active": updated["is_active"], "password_reset": bool(pw_hash)},
        )
        return updated

    def delete_user(self, *, user_id: int, actor: str, actor_ip: str | None) -> None:
        target = self.store.get_user_by_id(user_id)
        if not target:
            raise LookupError("User not found")
        if target["username"].lower() == actor.lower():
            raise ValueError("Cannot delete your own active account")
        if target["role"] == "admin" and target["is_active"] and self.store.count_active_admins() <= 1:
            raise ValueError("Cannot delete the last active admin")
        self.store.delete_user(user_id)
        self.store.append_audit_log(
            actor=actor,
            actor_ip=actor_ip,
            action="user.deleted",
            target=target["username"],
        )

    def create_api_key(self, *, name: str, scopes: list[str], actor: str, actor_ip: str | None) -> dict[str, Any]:
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("API key name is required")
        raw_key, prefix, key_hash = generate_api_key()
        rec = self.store.create_api_key(
            name=clean_name,
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=scopes,
            created_by=actor,
        )
        self.store.append_audit_log(
            actor=actor,
            actor_ip=actor_ip,
            action="apikey.created",
            target=f"{clean_name} ({prefix})",
            details={"scopes": rec["scopes"]},
        )
        return {**rec, "key": raw_key}

    def revoke_api_key(self, *, key_id: int, actor: str, actor_ip: str | None) -> dict[str, Any]:
        rec = self.store.revoke_api_key(key_id)
        if not rec:
            raise LookupError("API key not found")
        self.store.append_audit_log(
            actor=actor,
            actor_ip=actor_ip,
            action="apikey.revoked",
            target=f"{rec['name']} ({rec['key_prefix']})",
        )
        return rec

    def _issue_session(self, user_id: int, client_ip: str | None) -> str:
        raw, token_hash = generate_session_token()
        expires = (
            datetime.now(timezone.utc) + timedelta(hours=self.config.session_ttl_hours)
        ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        self.store.create_session(token_hash, user_id, expires, client_ip)
        return raw
