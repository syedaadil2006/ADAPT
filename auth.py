"""ADAPT API-key authentication with role-based access (viewer < analyst < admin).

Keys are 256-bit random tokens; only their SHA-256 is stored (a slow KDF adds nothing for random keys).
Send as `X-API-Key: <key>` or `Authorization: Bearer <key>`.
"""
import hashlib
import secrets

from fastapi import HTTPException, Request

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(storage, name: str, role: str, key: str | None = None) -> str:
    if role not in ROLES:
        raise ValueError(f"role must be one of {list(ROLES)}")
    key = key or "srdp_" + secrets.token_urlsafe(32)
    storage.key_create(name, hash_key(key), role)
    return key


def ensure_bootstrap_admin(storage, preset: str = "") -> str | None:
    """First start: create an admin key so the platform is never left open. Returns the key once, or None."""
    if storage.key_list():
        return None
    return create_key(storage, "bootstrap-admin", "admin", preset or None)


def require(min_role: str):
    """FastAPI dependency: authenticates the caller and enforces the minimum role."""
    needed = ROLES[min_role]

    def dep(request: Request):
        key = request.headers.get("x-api-key", "")
        auth = request.headers.get("authorization", "")
        if not key and auth.lower().startswith("bearer "):
            key = auth[7:].strip()
        principal = request.app.state.storage.key_lookup(hash_key(key)) if key else None
        if principal is None:
            raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
        request.state.principal = principal  # picked up by the audit middleware
        if ROLES[principal["role"]] < needed:
            raise HTTPException(403, f"requires role '{min_role}' (you are '{principal['role']}')")
        return principal

    return dep
