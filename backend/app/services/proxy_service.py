"""
System-Wide Local HTTP/HTTPS Threat Inspection Proxy.
Runs on 127.0.0.1:8888 (configurable) so any OS application, browser (Chrome/Edge/Firefox),
or CLI client configured to use the system proxy routes traffic through ThreatShield's ML engine.
"""

from __future__ import annotations

import asyncio
import html
import logging
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from app.core.config import settings
from app.services.correlation_service import correlation_engine
from app.services.websocket_manager import ws_manager

logger = logging.getLogger("InspectionProxy")


def _extract_host_port(netloc: str, default_port: int) -> Tuple[str, int]:
    """Extracts hostname and port cleanly from Host/CONNECT authority strings."""
    if netloc.startswith("["):
        # IPv6 literal e.g. [::1]:8000
        end = netloc.find("]")
        host = netloc[1:end] if end != -1 else netloc
        rest = netloc[end + 1 :] if end != -1 else ""
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port

    if ":" in netloc:
        host, port_str = netloc.rsplit(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return netloc, default_port


def _is_loopback_target(host: str) -> bool:
    """Prevents infinite loops or self-blocking on local ThreatShield API/Dashboard requests."""
    lower = host.strip().lower().strip("[]")
    return lower in ("127.0.0.1", "localhost", "::1")


def _build_block_html(result: Dict[str, Any]) -> bytes:
    """Renders a Velvet Midnight themed 403 block page for HTTP requests."""
    url_safe = html.escape(str(result.get("url", "")))
    verdict = html.escape(str(result.get("threat_type", "MALICIOUS")).upper())
    conf_pct = round(float(result.get("confidence", 0.0)) * 100, 1)
    risk = html.escape(str(result.get("risk_level", "High")).upper())
    summary = html.escape(str((result.get("explanation") or {}).get("human_summary", "Blocked by ThreatShield ML policy.")))

    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ThreatShield - Host Proxy Blocked Threat</title>
  <style>
    body {{
      background: #0c0915;
      color: #f1f5f9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      display: flex; align-items: center; justify-content: center;
      min-height: 100vh; margin: 0; padding: 24px;
    }}
    .card {{
      max-width: 680px; width: 100%;
      background: #120e20;
      border: 1px solid rgba(239, 68, 68, 0.45);
      border-left: 5px solid #ef4444;
      border-radius: 14px; padding: 32px;
      box-shadow: 0 18px 45px rgba(0, 0, 0, 0.6);
    }}
    .badge {{
      display: inline-block; padding: 4px 12px; border-radius: 999px;
      background: rgba(239, 68, 68, 0.16); color: #f87171;
      border: 1px solid rgba(239, 68, 68, 0.4);
      font-size: 12px; font-weight: 700; letter-spacing: 0.6px;
    }}
    h1 {{ margin: 14px 0 8px; font-size: 24px; color: #ffffff; }}
    .url-box {{
      background: #08060f; border: 1px solid rgba(168, 85, 247, 0.3);
      padding: 12px 14px; border-radius: 8px;
      font-family: Consolas, monospace; color: #c084fc;
      word-break: break-all; margin: 16px 0; font-size: 13px;
    }}
    .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 14px; }}
    .summary {{ color: #cbd5e1; line-height: 1.6; font-size: 14px; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">THREATSHIELD HOST PROXY INTERVENTION &bull; RISK: {risk}</span>
    <h1>Connection Blocked: {verdict} ({conf_pct}% Confidence)</h1>
    <div class="url-box">{url_safe}</div>
    <p class="summary">{summary}</p>
    <p class="meta">Protected at system host proxy layer (127.0.0.1:{settings.PROXY_PORT}).</p>
  </div>
</body>
</html>"""
    return body.encode("utf-8")


class ThreatInspectionProxy:
    """
    Lightweight asyncio forward HTTP & HTTPS-CONNECT inspection proxy powered by ThreatShield ML.
    """

    def __init__(
        self,
        predictor: Any,
        host: str = settings.PROXY_HOST,
        port: int = settings.PROXY_PORT,
        block_threshold: float = settings.THREAT_BLOCK_THRESHOLD,
    ):
        self.predictor = predictor
        self.host = host
        self.port = port
        self.block_threshold = block_threshold
        self._server: Optional[asyncio.AbstractServer] = None
        self.running: bool = False
        self.requests_inspected: int = 0
        self.threats_blocked: int = 0
        self.started_at: Optional[str] = None

    async def start(self) -> None:
        """Starts the non-blocking asyncio proxy server."""
        if self.running:
            return
        try:
            self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
            self.running = True
            self.started_at = time.strftime("%Y-%m-%d %H:%M:%S")
            sockets = self._server.sockets
            if sockets:
                self.port = sockets[0].getsockname()[1]
            logger.info("System-Wide Inspection Proxy active at http://%s:%d", self.host, self.port)
        except OSError as exc:
            logger.warning("Could not bind inspection proxy on %s:%d (%s)", self.host, self.port, exc)
            self.running = False

    async def stop(self) -> None:
        """Stops the proxy server gracefully."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.running = False
        logger.info("System-Wide Inspection Proxy stopped.")

    def status_snapshot(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "listen_address": f"{self.host}:{self.port}",
            "block_threshold": self.block_threshold,
            "requests_inspected": self.requests_inspected,
            "threats_blocked": self.threats_blocked,
            "started_at": self.started_at,
        }

    async def _evaluate_url(self, target_url: str) -> Dict[str, Any]:
        """Runs ML URL inspection and broadcasts blocked events to SecOps dashboard."""
        self.requests_inspected += 1
        res = await asyncio.to_thread(self.predictor.predict, target_url)
        should_block = bool(
            res.get("is_malicious") and float(res.get("confidence", 0.0)) >= self.block_threshold
        )

        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        correlation_engine.record_web_event({
            "event_type": "HOST_PROXY_INSPECTION",
            "url": target_url,
            "threat_type": res["threat_type"],
            "is_malicious": res["is_malicious"],
            "confidence": res["confidence"],
            "timestamp": timestamp,
            "client_ip": "127.0.0.1",
        })

        if should_block:
            self.threats_blocked += 1
            logger.warning(
                "Host Proxy BLOCKED %s (%s @ %.1f%%)",
                target_url,
                res["threat_type"].upper(),
                res["confidence"] * 100,
            )
            await ws_manager.broadcast({
                "type": "WEB_THREAT_DETECTED",
                "data": {**res, "source": "HOST_PROXY", "timestamp": timestamp},
            })

        return {"prediction": res, "blocked": should_block}

    @staticmethod
    async def _pipe_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            raw_head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            client_writer.close()
            return

        header_text = raw_head.decode("latin-1", errors="replace")
        lines = header_text.split("\r\n")
        if not lines or len(lines[0].split()) < 3:
            client_writer.close()
            return

        method, target, http_version = lines[0].split()[:3]
        raw_headers = lines[1:-2] if len(lines) >= 3 else []

        try:
            if method.upper() == "CONNECT":
                host, port = _extract_host_port(target, 443)
                if not _is_loopback_target(host) and self.predictor.is_loaded:
                    eval_res = await self._evaluate_url(f"https://{host}")
                    if eval_res["blocked"]:
                        pred = eval_res["prediction"]
                        resp = (
                            f"{http_version} 403 Forbidden\r\n"
                            "Content-Type: text/plain; charset=utf-8\r\n"
                            "X-ThreatShield-Blocked: true\r\n"
                            f"X-ThreatShield-Verdict: {pred['threat_type']}\r\n"
                            f"X-ThreatShield-Confidence: {pred['confidence']}\r\n"
                            "Connection: close\r\n\r\n"
                            f"Blocked by ThreatShield Host Proxy ({pred['threat_type'].upper()})."
                        ).encode("utf-8")
                        client_writer.write(resp)
                        await client_writer.drain()
                        return

                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=10.0
                )
                client_writer.write(f"{http_version} 200 Connection Established\r\n\r\n".encode("ascii"))
                await client_writer.drain()
                await asyncio.gather(
                    self._pipe_stream(client_reader, upstream_writer),
                    self._pipe_stream(upstream_reader, client_writer),
                )
                return

            # Plain HTTP proxy request
            parsed = urlsplit(target)
            if parsed.scheme and parsed.netloc:
                inspect_url = target
                host, port = _extract_host_port(parsed.netloc, 80)
                rel_path = parsed.path or "/"
                if parsed.query:
                    rel_path = f"{rel_path}?{parsed.query}"
            else:
                host_hdr = ""
                for h in raw_headers:
                    if h.lower().startswith("host:"):
                        host_hdr = h.split(":", 1)[1].strip()
                        break
                host, port = _extract_host_port(host_hdr, 80)
                rel_path = target
                inspect_url = f"http://{host_hdr}{target}" if host_hdr else target

            if host and not _is_loopback_target(host) and self.predictor.is_loaded:
                eval_res = await self._evaluate_url(inspect_url)
                if eval_res["blocked"]:
                    pred = eval_res["prediction"]
                    body = _build_block_html(pred)
                    resp_headers = (
                        f"{http_version} 403 Forbidden\r\n"
                        "Content-Type: text/html; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        "X-ThreatShield-Blocked: true\r\n"
                        f"X-ThreatShield-Verdict: {pred['threat_type']}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    client_writer.write(resp_headers + body)
                    await client_writer.drain()
                    return

            if not host:
                client_writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
                return

            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=10.0
            )

            # Rebuild relative HTTP request stripping hop-by-hop Proxy-* headers
            rebuilt_lines = [f"{method} {rel_path} {http_version}"]
            for h in raw_headers:
                if not h.lower().startswith("proxy-"):
                    rebuilt_lines.append(h)
            outbound_head = ("\r\n".join(rebuilt_lines) + "\r\n\r\n").encode("latin-1")

            upstream_writer.write(outbound_head)
            await upstream_writer.drain()

            await asyncio.gather(
                self._pipe_stream(client_reader, upstream_writer),
                self._pipe_stream(upstream_reader, client_writer),
            )
        except Exception as exc:
            logger.debug("Proxy connection error (%s %s): %s", method, target, exc)
            try:
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
            except Exception:
                pass
        finally:
            for writer in (upstream_writer, client_writer):
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass
