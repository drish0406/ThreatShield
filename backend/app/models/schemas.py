"""
Pydantic Schemas for Request & Response Data Validation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class URLClassificationRequest(BaseModel):
    url: str = Field(..., description="Target URL string to analyze for threats")
    correlation_id: Optional[str] = Field(None, description="Optional client-side tracking ID")
    client_ip: Optional[str] = Field("127.0.0.1", description="Client IP address")


class URLClassificationResponse(BaseModel):
    url: str
    threat_type: str = Field(..., description="benign, phishing, malware, or defacement")
    is_malicious: bool
    confidence: float
    class_probabilities: Dict[str, float]
    lexical_features: Dict[str, float]
    whitelist_bypassed: bool = False
    inference_time_ms: float
    timestamp: str
    risk_level: Optional[str] = "Low"
    explanation: Optional[Dict[str, Any]] = None
    mitre_techniques: Optional[List[str]] = Field(default_factory=list)


class WebTelemetryEvent(BaseModel):
    event_type: str = "WEB_NAVIGATION"
    url: str
    threat_type: Optional[str] = "unknown"
    confidence: Optional[float] = 0.0
    download_filename: Optional[str] = None
    client_ip: Optional[str] = "127.0.0.1"
    timestamp: Optional[str] = None


class HostTelemetryEvent(BaseModel):
    timestamp: str
    file_name: str
    file_path: str
    file_size: int
    sha256: str
    is_threat: bool
    action: str = Field(..., description="ALLOWED or QUARANTINED")
    threat_name: Optional[str] = None
    threat_type: Optional[str] = None
    severity: Optional[str] = None
    quarantine_id: Optional[str] = None


class ThreatProvenanceRecord(BaseModel):
    provenance_id: str
    matched_at: str
    web_url: str
    web_threat_verdict: str
    web_confidence: float
    downloaded_filename: str
    host_file_path: str
    file_sha256: str
    host_action: str
    threat_signature: Optional[str] = None
    quarantine_id: Optional[str] = None
    time_delta_seconds: float


class SignatureCreateRequest(BaseModel):
    sha256: str
    threat_name: str
    threat_type: str = "Malware"
    severity: str = "High"


class QuarantineActionRequest(BaseModel):
    quarantine_id: str
