"""
Unit tests for the orders blueprint.
JWT_PUBLIC_KEY, JWT_ISSUER, JWT_AUDIENCE and DB_URL are injected from the CI
environment via GitHub Actions secrets — they are not present in this file.
"""
import json
from unittest.mock import MagicMock, patch

import pytest

from app import create_app


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("JWT_ISSUER", "https://test.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "orders-api-test")
    monkeypatch.setenv("JWT_PUBLIC_KEY", "test-key-placeholder")
    monkeypatch.setenv("DB_URL", "postgresql://test:test@localhost/test")
    return create_app()


@pytest.fixture
def client(app):
    return app.test_client()


def _auth_header(monkeypatch, tenant_id="tenant-001"):
    """Patch verify_request to return a fixed AuthContext without a real JWT."""
    from app.auth import AuthContext
    ctx = AuthContext(subject="sub-001", tenant_id=tenant_id, roles=["user"])
    monkeypatch.setattr("app.orders.verify_request", lambda _req: ctx)
    return {"Authorization": "Bearer fixture-token"}


def test_get_order_not_found(client, monkeypatch):
    headers = _auth_header(monkeypatch)
    with patch("app.orders.db_cursor") as mock_db:
        mock_db.return_value.__enter__.return_value.fetchone.return_value = None
        resp = client.get("/api/v1/orders/ord-999", headers=headers)
    assert resp.status_code == 404


def test_list_orders_returns_empty_list(client, monkeypatch):
    headers = _auth_header(monkeypatch)
    with patch("app.orders.db_cursor") as mock_db:
        mock_db.return_value.__enter__.return_value.fetchall.return_value = []
        resp = client.get("/api/v1/orders", headers=headers)
    assert resp.status_code == 200
    assert resp.get_json() == []


def test_create_order_validates_items(client, monkeypatch):
    headers = _auth_header(monkeypatch)
    resp = client.post(
        "/api/v1/orders",
        json={"customerId": "cust-001", "items": []},
        headers=headers,
    )
    assert resp.status_code == 400


def test_unauthenticated_returns_401(client):
    resp = client.get("/api/v1/orders/ord-001")
    assert resp.status_code == 401
