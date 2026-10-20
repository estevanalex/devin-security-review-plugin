from fastapi import FastAPI
from .orders import router as orders_router
from .webhooks import router as webhooks_router

app = FastAPI(title="Orders API")
app.include_router(orders_router, prefix="/api/v1")
app.include_router(webhooks_router)


@app.get("/health")
def health():
    return {"status": "ok"}
