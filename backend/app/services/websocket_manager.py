"""
WebSocket Connection Manager for Real-Time SecOps Dashboard Telemetry.
"""

from __future__ import annotations

import logging
from typing import List
from fastapi import WebSocket

logger = logging.getLogger("WebSocketManager")


class TelemetryConnectionManager:
    """Manages active browser client WebSocket connections and broadcasts live alerts."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("New dashboard WebSocket connected. Total active: %d", len(self.active_connections))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info("Dashboard client disconnected. Remaining: %d", len(self.active_connections))

    async def broadcast(self, message: dict) -> None:
        """Broadcasts event payload to all connected frontend clients."""
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)


ws_manager = TelemetryConnectionManager()
