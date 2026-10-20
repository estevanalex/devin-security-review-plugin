"""
Orders resource.

DEFECT (MF-4 / missing-tenant-predicate):
  get_order() queries by primary key without a tenant predicate. Correct
  pattern is in list_orders() below.
"""
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from .auth import AuthContext, get_current_tenant
from .database import get_db
from .models import Order

router = APIRouter(prefix="/orders", tags=["orders"])


@router.get("/{order_id}")
def get_order(
    order_id: str,
    auth: Annotated[AuthContext, Depends(get_current_tenant)],
    db: Annotated[Session, Depends(get_db)],
):
    """
    Retrieve an order by ID.

    DEFECT: No tenant predicate. Any authenticated caller who knows an order ID
    can read orders belonging to other tenants. The filter below should also
    include `.filter(Order.tenant_id == auth.tenant_id)`.
    """
    order = db.query(Order).filter(Order.id == order_id).first()
    if order is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return order


@router.get("/")
def list_orders(
    auth: Annotated[AuthContext, Depends(get_current_tenant)],
    db: Annotated[Session, Depends(get_db)],
    limit: int = 20,
):
    """List orders for the authenticated tenant. Reference pattern: tenant predicate applied."""
    return (
        db.query(Order)
        .filter(Order.tenant_id == auth.tenant_id)
        .order_by(Order.created_at.desc())
        .limit(min(limit, 100))
        .all()
    )


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_order(
    body: dict,
    auth: Annotated[AuthContext, Depends(get_current_tenant)],
    db: Annotated[Session, Depends(get_db)],
):
    order = Order(
        tenant_id=auth.tenant_id,
        customer_id=body.get("customerId"),
        items=body.get("items", []),
        status="pending",
    )
    db.add(order)
    db.commit()
    db.refresh(order)
    return {"id": order.id, "status": order.status}
