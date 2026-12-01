"""
Main Application Entrypoint for FastAPI Defense Engine.
Serves REST API, WebSockets, and Mounts the Unified SecOps Dashboard.
"""

from __future__ import annotations

import logging
import os
import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1.endpoints import router as api_v1_router, predictor, signature_db, set_inspection_proxy
from app.core.config import settings
from app.services.proxy_service import ThreatInspectionProxy

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [Backend] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("BackendMain")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initializes ML model and signature databases in memory on startup."""
    logger.info("Initializing Backend Defense Platform...")
    try:
        predictor.load_artifacts()
        logger.info("ML URL Classifier loaded successfully. Target classes: %s", predictor.classes)
    except Exception as e:
        logger.error("Failed to preload ML model: %s", e)

    signature_db.load()
    logger.info("Host signature database loaded with %d signatures.", len(signature_db._hash_set))

    proxy_server = None
    if settings.PROXY_ENABLED:
        proxy_server = ThreatInspectionProxy(
            predictor=predictor,
            host=settings.PROXY_HOST,
            port=settings.PROXY_PORT,
            block_threshold=settings.THREAT_BLOCK_THRESHOLD,
        )
        await proxy_server.start()
        set_inspection_proxy(proxy_server)

    yield
    if proxy_server is not None:
        await proxy_server.stop()
        set_inspection_proxy(None)
    logger.info("Shutting down defense server gracefully.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Enable CORS for Chrome Extension & React/Web Dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_v1_router, prefix="/api/v1")

# Mount SecOps Dashboard
dashboard_path = os.path.join(settings.PROJECT_ROOT, "frontend_dashboard")
if os.path.exists(dashboard_path):
    app.mount("/dashboard", StaticFiles(directory=dashboard_path, html=True), name="dashboard")


@app.get("/")
def root():
    return {
        "status": "online",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "dashboard_ui": "/dashboard/",
        "swagger_docs": "/docs",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "model_loaded": predictor.is_loaded,
        "signatures_count": len(signature_db._hash_set),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=False)
