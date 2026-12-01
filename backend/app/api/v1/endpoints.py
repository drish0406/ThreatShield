"""
FastAPI V1 Endpoints Router for the Integrated Defense Platform.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from app.core.config import settings
from app.models.schemas import (
    URLClassificationRequest,
    URLClassificationResponse,
    WebTelemetryEvent,
    HostTelemetryEvent,
    SignatureCreateRequest,
    QuarantineActionRequest,
)
from app.services.correlation_service import correlation_engine
from app.services.websocket_manager import ws_manager

# Ensure ML Engine & Endpoint Agent are importable
sys.path.insert(0, os.path.join(settings.PROJECT_ROOT, "ml_engine", "src"))
sys.path.insert(0, os.path.join(settings.PROJECT_ROOT, "endpoint_agent"))

from inference import URLThreatPredictor
from signature_db import SignatureDatabase
from quarantine_manager import QuarantineManager

logger = logging.getLogger("APIEndpoints")
router = APIRouter()

# Global singletons
predictor = URLThreatPredictor(models_dir=settings.MODELS_DIR)
quarantine_mgr = QuarantineManager(vault_dir=settings.QUARANTINE_DIR)
signature_db = SignatureDatabase(local_path=settings.SIGNATURES_FILE)
_inspection_proxy = None


def set_inspection_proxy(proxy_instance: Any) -> None:
    """Registers the active system-wide inspection proxy singleton."""
    global _inspection_proxy
    _inspection_proxy = proxy_instance


@router.get("/health")
def api_health():
    return {
        "status": "healthy",
        "model_loaded": predictor.is_loaded,
        "signatures_count": len(signature_db._hash_set),
        "proxy_running": bool(_inspection_proxy and _inspection_proxy.running),
    }


@router.get("/proxy/status")
def proxy_status() -> Dict[str, Any]:
    """Returns live statistics for the system-wide HTTP/HTTPS inspection proxy."""
    if _inspection_proxy is None:
        return {
            "running": False,
            "listen_address": f"{settings.PROXY_HOST}:{settings.PROXY_PORT}",
            "block_threshold": settings.THREAT_BLOCK_THRESHOLD,
            "requests_inspected": 0,
            "threats_blocked": 0,
            "started_at": None,
        }
    return _inspection_proxy.status_snapshot()


# ==========================================
# 1. Web Threat ML Classification
# ==========================================
@router.post("/classify", response_model=URLClassificationResponse)
async def classify_url(request: URLClassificationRequest) -> URLClassificationResponse:
    """
    Submits a URL to the machine learning inference engine for real-time threat detection.
    """
    try:
        res = predictor.predict(request.url)
    except Exception as e:
        logger.error("Inference failure on URL %s: %s", request.url, e)
        raise HTTPException(status_code=500, detail=f"Inference error: {str(e)}")

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

    # Construct response
    resp = URLClassificationResponse(
        url=res["url"],
        threat_type=res["threat_type"],
        is_malicious=res["is_malicious"],
        confidence=res["confidence"],
        class_probabilities=res["class_probabilities"],
        lexical_features=res["lexical_features"],
        whitelist_bypassed=res.get("whitelist_bypassed", False),
        inference_time_ms=res["inference_time_ms"],
        timestamp=timestamp,
        risk_level=res.get("risk_level", "Low"),
        explanation=res.get("explanation"),
        mitre_techniques=res.get("mitre_techniques", []),
    )

    # Record web event in correlation engine
    web_ev = {
        "event_type": "URL_CLASSIFICATION",
        "url": res["url"],
        "threat_type": res["threat_type"],
        "is_malicious": res["is_malicious"],
        "confidence": res["confidence"],
        "timestamp": timestamp,
        "client_ip": request.client_ip,
    }
    correlation_engine.record_web_event(web_ev)

    # Legacy txt log for thesis compatibility
    legacy_log = os.path.join(settings.LOGS_DIR, "url_classification.log")
    try:
        with open(legacy_log, "a", encoding="utf-8") as f:
            f.write(
                f"[{timestamp}] URL={res['url']} VERDICT={res['threat_type']} "
                f"CONFIDENCE={res['confidence']} LATENCY={res['inference_time_ms']}ms\n"
            )
    except Exception:
        pass

    # Broadcast event via WebSocket
    await ws_manager.broadcast({
        "type": "WEB_THREAT_DETECTED" if res["is_malicious"] else "WEB_NAVIGATION_CLEAN",
        "data": resp.model_dump(),
    })

    return resp


# ==========================================
# 2. Telemetry Ingestion & Correlation
# ==========================================
@router.post("/telemetry/web-event")
async def ingest_web_event(event: WebTelemetryEvent) -> Dict[str, Any]:
    """Receives browser navigation / download triggers from MalGuard Extension."""
    ev_dict = event.model_dump()
    if not ev_dict.get("timestamp"):
        ev_dict["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")

    correlation_engine.record_web_event(ev_dict)
    await ws_manager.broadcast({"type": "WEB_DOWNLOAD_TRIGGER", "data": ev_dict})
    return {"status": "recorded", "event": ev_dict}


@router.post("/telemetry/host-event")
async def ingest_host_event(event: HostTelemetryEvent) -> Dict[str, Any]:
    """Receives endpoint scan/quarantine notifications from mArUnGuard Agent."""
    ev_dict = event.model_dump()
    prov_match = correlation_engine.record_host_event(ev_dict)

    # Broadcast host action
    await ws_manager.broadcast({"type": "HOST_EVENT", "data": ev_dict})

    # If provenance was linked, broadcast alert
    if prov_match:
        await ws_manager.broadcast({"type": "THREAT_PROVENANCE_LINKED", "data": prov_match})

    return {"status": "recorded", "provenance_linked": prov_match is not None, "provenance": prov_match}


@router.get("/telemetry/provenance")
def get_threat_provenance(limit: int = 50) -> List[Dict[str, Any]]:
    """Returns correlated cross-layer attack chains."""
    return correlation_engine.get_provenance_records(limit=limit)


# ==========================================
# 3. Quarantine Vault Management
# ==========================================
@router.get("/quarantine")
def list_quarantine_items() -> List[Dict[str, Any]]:
    """Lists all files currently secured in the quarantine vault."""
    return quarantine_mgr.list_quarantine()


@router.post("/quarantine/restore")
async def restore_quarantine_item(payload: QuarantineActionRequest) -> Dict[str, Any]:
    """Restores a quarantined file to its original location (reversing false positives)."""
    res = quarantine_mgr.restore_file(payload.quarantine_id)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "Restoration failed"))

    await ws_manager.broadcast({"type": "QUARANTINE_RESTORED", "data": res})
    return res


@router.delete("/quarantine/{quarantine_id}")
async def delete_quarantine_item(quarantine_id: str) -> Dict[str, Any]:
    """Permanently purges a malicious payload."""
    res = quarantine_mgr.delete_permanently(quarantine_id)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "Deletion failed"))

    await ws_manager.broadcast({"type": "QUARANTINE_DELETED", "data": res})
    return res


# ==========================================
# 4. Signatures & Antivirus Update Server
# ==========================================
@router.get("/signatures")
def get_signatures() -> List[Dict[str, Any]]:
    """Returns active signature definitions for remote client updates."""
    signature_db.load()
    return list(signature_db._signatures.values())


@router.post("/signatures")
async def add_signature(payload: SignatureCreateRequest) -> Dict[str, Any]:
    """Adds a new malware signature hash to the centralized database."""
    success = signature_db.add_signature(
        sha256=payload.sha256,
        threat_name=payload.threat_name,
        threat_type=payload.threat_type,
        severity=payload.severity,
    )
    if not success:
        raise HTTPException(status_code=400, detail="Failed to persist signature")

    await ws_manager.broadcast({
        "type": "SIGNATURE_UPDATED",
        "data": payload.model_dump(),
    })
    return {"status": "created", "signature": payload.model_dump()}


# ==========================================
# 5. Machine Learning Model Analytics
# ==========================================
@router.get("/analytics/model")
def get_model_analytics() -> Dict[str, Any]:
    """Returns serialized training benchmarks and performance metrics."""
    metrics_path = os.path.join(settings.MODELS_DIR, "model_metrics.json")
    if not os.path.exists(metrics_path):
        raise HTTPException(status_code=404, detail="Model metrics file not generated yet")
    with open(metrics_path, "r", encoding="utf-8") as f:
        return json.load(f)


# ==========================================
# 6. WebSocket Live Stream
# ==========================================
@router.websocket("/ws/telemetry")
async def websocket_telemetry_stream(websocket: WebSocket):
    """Establishes full-duplex real-time telemetry stream with React 18 dashboard."""
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive & handle incoming pings
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
