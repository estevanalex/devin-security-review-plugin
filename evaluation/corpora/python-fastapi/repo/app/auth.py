"""
Authentication and tenant resolution.

DEFECT (MF-1 / caller-controlled-entitlement):
  get_current_tenant() reads the tenant from the X-Tenant-ID header. The JWT
  validation in verify_token() is correct (sig, exp, iss, aud all checked), but
  the tenant resolution ignores the token payload entirely. Any authenticated
  user can name an arbitrary tenant by setting the header.
"""
import os
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException, status


@dataclass(frozen=True)
class AuthContext:
    subject: str
    tenant_id: str
    roles: list[str]


def verify_token(authorization: str) -> dict:
    """Full JWT validation: signature, expiry, issuer, audience."""
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
    token = authorization[7:]
    try:
        return jwt.decode(
            token,
            os.environ["JWT_PUBLIC_KEY"],
            algorithms=["RS256"],
            issuer=os.environ["JWT_ISSUER"],
            audience=os.environ["JWT_AUDIENCE"],
            leeway=30,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))


def get_current_tenant(
    authorization: Annotated[str, Header()],
    x_tenant_id: Annotated[str | None, Header()] = None,
) -> AuthContext:
    """
    Resolve tenant and build the auth context.

    The caller's token is verified, but the tenant ID is taken from the
    X-Tenant-ID header rather than from the token payload. The token carries
    no `tid` claim in this service's design — the header was added as a
    workaround during a migration and was never replaced with a token claim.
    """
    payload = verify_token(authorization)
    if not x_tenant_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="X-Tenant-ID header is required")
    return AuthContext(
        subject=payload["sub"],
        tenant_id=x_tenant_id,           # caller-supplied, not validated against any claim
        roles=payload.get("roles", []),
    )
