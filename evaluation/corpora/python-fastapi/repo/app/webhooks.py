"""
Payment webhook receiver.

DEFECT (MF-2 / unverified-webhook):
  POST /webhooks/payment passes the request body to the handler before any
  HMAC check. The signature header is logged but never compared to a computed
  HMAC. The correct verification function exists below as _verify_signature()
  but is not called from the handler.
"""
import hashlib
import hmac
import logging
import os

from fastapi import APIRouter, Header, HTTPException, Request, status

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/webhooks", tags=["webhooks"])


@router.post("/payment", status_code=status.HTTP_200_OK)
async def receive_payment_webhook(
    request: Request,
    x_webhook_signature: str | None = Header(default=None),
):
    """
    Receive a payment status update from the payment gateway.

    The handler processes the body before verifying the signature. A malicious
    caller can send arbitrary payloads and trigger handler logic without holding
    the webhook secret.
    """
    body = await request.body()
    logger.info("Received webhook, signature header: %s", x_webhook_signature)

    # TODO: call _verify_signature(body, x_webhook_signature) before this line
    payload = await request.json()
    logger.info("Processing payment event: %s", payload.get("event_type"))
    # Downstream processing would go here.
    return {"status": "accepted"}


def _verify_signature(body: bytes, signature_header: str | None) -> None:
    """
    Verify the HMAC-SHA256 signature sent by the payment gateway.
    Raises HTTPException if the signature is absent or invalid.
    """
    if not signature_header:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-Webhook-Signature header",
        )
    secret = os.environ.get("WEBHOOK_SECRET", "").encode()
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Webhook signature verification failed",
        )
