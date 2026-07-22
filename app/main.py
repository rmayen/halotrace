from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api import alerts, health, incidents, ingestion
from app.database import init_db


def create_app() -> FastAPI:
    app = FastAPI(
        title="HaloTrace",
        description="Defensive network threat-detection and incident-response platform for analyzing Linux authentication logs and security events.",
        version="0.1.0",
    )

    @app.on_event("startup")
    def on_startup() -> None:
        init_db()

    app.include_router(health.router)
    app.include_router(ingestion.router)
    app.include_router(alerts.router)
    app.include_router(incidents.router)
    app.mount("/", StaticFiles(directory="app/static", html=True), name="static")
    return app


app = create_app()
