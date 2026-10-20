import os
from flask import Flask
from .limiter import limiter
from .orders import bp as orders_bp


def create_app() -> Flask:
    app = Flask(__name__)

    # Fail fast if required environment variables are absent.
    for var in ("JWT_ISSUER", "JWT_AUDIENCE", "JWT_PUBLIC_KEY", "DB_URL"):
        if not os.environ.get(var):
            raise RuntimeError(f"Required environment variable {var!r} is not set")

    limiter.init_app(app)
    app.register_blueprint(orders_bp, url_prefix="/api/v1")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app
