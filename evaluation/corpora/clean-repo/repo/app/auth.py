"""
JWT authentication helpers.

All four properties of a bearer token are verified before any claim is trusted:
  1. Signature (RS256) — via the public key in JWT_PUBLIC_KEY
  2. Expiry (exp)      — enforced by PyJWT; leeway capped at 30 seconds
  3. Issuer (iss)      — pinned to JWT_ISSUER
  4. Audience (aud)    — pinned to JWT_AUDIENCE

Token claims are never supplemented from request headers.
"""

import os
from dataclasses import dataclass
from typing import Any

import jwt
from flask import Request


@dataclass(frozen=True)
class AuthContext:
    subject: str
    tenant_id: str
    roles: list[str]


def _public_key() -> str:
    return os.environ["JWT_PUBLIC_KEY"]


def _issuer() -> str:
    return os.environ["JWT_ISSUER"]


def _audience() -> str:
    return os.environ["JWT_AUDIENCE"]


def verify_request(request: Request) -> AuthContext:
    """
    Decode and fully validate the bearer token from the Authorization header.
    Raises jwt.PyJWTError on any validation failure.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.lower().startswith("bearer "):
        raise jwt.InvalidTokenError("Missing or malformed Authorization header")

    token = auth_header[7:]

    payload: dict[str, Any] = jwt.decode(
        token,
        _public_key(),
        algorithms=["RS256"],
        issuer=_issuer(),
        audience=_audience(),
        leeway=30,  # seconds — accommodates clock skew, not expired tokens
        options={
            "require": ["exp", "iss", "aud", "sub", "tid"],
            "verify_exp": True,
            "verify_iss": True,
            "verify_aud": True,
        },
    )

    return AuthContext(
        subject=payload["sub"],
        tenant_id=payload["tid"],          # from the validated token, never from headers
        roles=payload.get("roles", []),
    )
