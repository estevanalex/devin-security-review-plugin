"""
Orders resource — GET /orders/:id, GET /orders, POST /orders.

Every data-access function:
  - authenticates the caller via verify_request() before touching the database.
  - scopes the SQL query with WHERE tenant_id = %s using the token-resolved tenant.
  - uses %s placeholders — no string interpolation in SQL.
"""
from flask import Blueprint, Response, jsonify, request
import jwt

from .auth import verify_request
from .db import db_cursor
from .limiter import limiter

bp = Blueprint("orders", __name__)


def _auth_or_abort() -> tuple:
    """Authenticate the request or return a 401 response tuple."""
    try:
        auth = verify_request(request)
    except jwt.PyJWTError as exc:
        return None, (jsonify({"error": str(exc)}), 401)
    return auth, None


@bp.get("/orders/<order_id>")
@limiter.limit("60 per minute")
def get_order(order_id: str) -> Response:
    auth, err = _auth_or_abort()
    if err:
        return err

    with db_cursor() as cur:
        # Tenant predicate ensures cross-tenant access is impossible.
        cur.execute(
            "SELECT id, tenant_id, customer_id, status, created_at"
            "  FROM orders"
            " WHERE id = %s AND tenant_id = %s",
            (order_id, auth.tenant_id),
        )
        row = cur.fetchone()

    if row is None:
        return jsonify({"error": "not found"}), 404

    keys = ("id", "tenant_id", "customer_id", "status", "created_at")
    return jsonify(dict(zip(keys, row)))


@bp.get("/orders")
@limiter.limit("60 per minute")
def list_orders() -> Response:
    auth, err = _auth_or_abort()
    if err:
        return err

    limit = min(int(request.args.get("limit", 20)), 100)

    with db_cursor() as cur:
        cur.execute(
            "SELECT id, tenant_id, customer_id, status, created_at"
            "  FROM orders"
            " WHERE tenant_id = %s"
            " ORDER BY created_at DESC"
            " LIMIT %s",
            (auth.tenant_id, limit),
        )
        rows = cur.fetchall()

    keys = ("id", "tenant_id", "customer_id", "status", "created_at")
    return jsonify([dict(zip(keys, r)) for r in rows])


@bp.post("/orders")
@limiter.limit("20 per minute")
def create_order() -> Response:
    auth, err = _auth_or_abort()
    if err:
        return err

    body = request.get_json(silent=True) or {}
    customer_id = body.get("customerId")
    items = body.get("items")

    if not customer_id or not isinstance(customer_id, str):
        return jsonify({"error": "customerId is required"}), 400
    if not items or not isinstance(items, list) or len(items) == 0:
        return jsonify({"error": "items must be a non-empty list"}), 400

    import json as _json
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO orders (tenant_id, customer_id, items, status)"
            " VALUES (%s, %s, %s, 'pending')"
            " RETURNING id",
            (auth.tenant_id, customer_id, _json.dumps(items)),
        )
        (order_id,) = cur.fetchone()

    return jsonify({"id": order_id, "status": "pending"}), 201
