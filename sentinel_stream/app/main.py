"""
Sentinel-Stream: DevSecOps Threat Intelligence API
Scans simulated network logs for malicious patterns.
"""

import logging
import json
import time
import uuid
from datetime import datetime
from typing import List, Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, IPvAnyAddress

from threat_intel import ThreatIntelEngine, ThreatLevel, ThreatResult

# ── Structured JSON logging for ELK ─────────────────────────────────────────
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel-stream")


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        log_obj = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "service": "sentinel-stream",
            "message": record.getMessage(),
            "logger": record.name,
        }
        if hasattr(record, "extra"):
            log_obj.update(record.extra)
        return json.dumps(log_obj)


handler = logging.StreamHandler()
handler.setFormatter(JSONFormatter())
logger.handlers = [handler]
logger.propagate = False


# ── Lifespan (startup / shutdown) ────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Sentinel-Stream API starting up")
    app.state.engine = ThreatIntelEngine()
    app.state.scan_counter = 0
    yield
    logger.info("Sentinel-Stream API shutting down")


# ── App factory ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="Sentinel-Stream Threat Intel API",
    description="DevSecOps pipeline: scans network logs for malicious patterns",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Request / Response schemas ────────────────────────────────────────────────
class LogEntry(BaseModel):
    source_ip: str = Field(..., example="192.168.1.100")
    destination_ip: str = Field(..., example="10.0.0.1")
    port: int = Field(..., ge=1, le=65535, example=443)
    protocol: str = Field(..., example="TCP")
    payload: Optional[str] = Field(None, example="GET /admin HTTP/1.1")
    timestamp: Optional[str] = Field(default_factory=lambda: datetime.utcnow().isoformat())
    bytes_transferred: Optional[int] = Field(None, ge=0)


class ScanRequest(BaseModel):
    logs: List[LogEntry] = Field(..., min_items=1, max_items=1000)
    scan_id: Optional[str] = Field(default_factory=lambda: str(uuid.uuid4()))


class ScanResponse(BaseModel):
    scan_id: str
    scanned_at: str
    total_logs: int
    threats_detected: int
    results: List[ThreatResult]
    summary: dict


# ── Middleware: request tracing ───────────────────────────────────────────────
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.time()
    req_id = str(uuid.uuid4())[:8]
    response = await call_next(request)
    duration_ms = round((time.time() - start) * 1000, 2)
    logger.info(
        "HTTP request",
        extra={
            "request_id": req_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


# ── Endpoints ─────────────────────────────────────────────────────────────────
@app.get("/", tags=["Health"])
async def root():
    return {"service": "Sentinel-Stream", "status": "operational", "version": "1.0.0"}


@app.get("/health", tags=["Health"])
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "scans_processed": app.state.scan_counter,
    }


@app.get("/metrics", tags=["Monitoring"])
async def metrics():
    """Prometheus-style plain-text metrics for Kubernetes HPA."""
    counter = app.state.scan_counter
    content = (
        "# HELP sentinel_scans_total Total number of log scans processed\n"
        "# TYPE sentinel_scans_total counter\n"
        f"sentinel_scans_total {counter}\n"
    )
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(content, media_type="text/plain")


@app.post("/scan", response_model=ScanResponse, tags=["Threat Intel"])
async def scan_logs(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Accepts a batch of network log entries and returns threat analysis.
    Each entry is scored by the ThreatIntelEngine using pattern matching,
    IP reputation lookup, and heuristic analysis.
    """
    engine: ThreatIntelEngine = app.state.engine

    results: List[ThreatResult] = []
    for entry in request.logs:
        result = engine.analyze(entry.dict())
        results.append(result)

    threats = [r for r in results if r.threat_level != ThreatLevel.CLEAN]

    summary = {
        "clean": sum(1 for r in results if r.threat_level == ThreatLevel.CLEAN),
        "low": sum(1 for r in results if r.threat_level == ThreatLevel.LOW),
        "medium": sum(1 for r in results if r.threat_level == ThreatLevel.MEDIUM),
        "high": sum(1 for r in results if r.threat_level == ThreatLevel.HIGH),
        "critical": sum(1 for r in results if r.threat_level == ThreatLevel.CRITICAL),
    }

    background_tasks.add_task(
        _emit_threat_log, request.scan_id, len(threats), summary
    )
    app.state.scan_counter += 1

    return ScanResponse(
        scan_id=request.scan_id,
        scanned_at=datetime.utcnow().isoformat() + "Z",
        total_logs=len(request.logs),
        threats_detected=len(threats),
        results=results,
        summary=summary,
    )


@app.get("/threats/simulate", tags=["Threat Intel"])
async def simulate_threat_logs():
    """Generate a batch of simulated network log entries for testing."""
    from threat_intel import generate_sample_logs
    return {"logs": generate_sample_logs(20)}


def _emit_threat_log(scan_id: str, threat_count: int, summary: dict):
    logger.info(
        "Scan completed",
        extra={
            "scan_id": scan_id,
            "threats_detected": threat_count,
            "summary": summary,
            "event_type": "scan_result",
        },
    )
