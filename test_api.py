"""
Sentinel-Stream — Automated test suite (pytest + httpx)
Run: pytest app/tests/ -v
"""

import pytest
from fastapi.testclient import TestClient

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from main import app
from threat_intel import ThreatIntelEngine, ThreatLevel, ThreatCategory


# ── Fixtures ──────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def engine():
    return ThreatIntelEngine()


# ── Health endpoints ──────────────────────────────────────────────────────────
class TestHealth:
    def test_root_returns_200(self, client):
        r = client.get("/")
        assert r.status_code == 200
        assert r.json()["service"] == "Sentinel-Stream"

    def test_health_check(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "healthy"
        assert "timestamp" in body

    def test_metrics_endpoint(self, client):
        r = client.get("/metrics")
        assert r.status_code == 200
        assert "sentinel_scans_total" in r.text


# ── Threat analysis engine unit tests ────────────────────────────────────────
class TestThreatIntelEngine:
    def test_clean_log(self, engine):
        log = {
            "source_ip": "10.0.0.5",
            "destination_ip": "10.0.0.1",
            "port": 443,
            "protocol": "TCP",
            "payload": "GET /api/health HTTP/1.1",
            "bytes_transferred": 512,
        }
        result = engine.analyze(log)
        assert result.threat_level == ThreatLevel.CLEAN
        assert result.threat_category == ThreatCategory.NONE
        assert result.confidence == 0.0

    def test_known_malicious_ip(self, engine):
        log = {
            "source_ip": "185.220.101.1",   # in MALICIOUS_IP_FEED
            "destination_ip": "10.0.0.1",
            "port": 443,
            "protocol": "TCP",
            "payload": "GET / HTTP/1.1",
            "bytes_transferred": 256,
        }
        result = engine.analyze(log)
        assert result.threat_level == ThreatLevel.CRITICAL
        assert result.threat_category == ThreatCategory.KNOWN_MALICIOUS_IP
        assert result.confidence >= 0.95

    def test_sql_injection_detection(self, engine):
        log = {
            "source_ip": "192.168.1.50",
            "destination_ip": "10.0.0.1",
            "port": 80,
            "protocol": "TCP",
            "payload": "GET /search?q=1' UNION SELECT username,password FROM users-- HTTP/1.1",
            "bytes_transferred": 320,
        }
        result = engine.analyze(log)
        assert result.threat_category == ThreatCategory.SQL_INJECTION
        assert result.threat_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)

    def test_xss_detection(self, engine):
        log = {
            "source_ip": "192.168.1.60",
            "destination_ip": "10.0.0.1",
            "port": 80,
            "protocol": "TCP",
            "payload": "POST /comment HTTP/1.1 body=<script>alert(document.cookie)</script>",
            "bytes_transferred": 180,
        }
        result = engine.analyze(log)
        assert result.threat_category == ThreatCategory.XSS
        assert result.threat_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)

    def test_path_traversal_detection(self, engine):
        log = {
            "source_ip": "192.168.1.70",
            "destination_ip": "10.0.0.1",
            "port": 8080,
            "protocol": "TCP",
            "payload": "GET /../../../etc/passwd HTTP/1.1",
            "bytes_transferred": 200,
        }
        result = engine.analyze(log)
        assert result.threat_category == ThreatCategory.PATH_TRAVERSAL

    def test_suspicious_port(self, engine):
        log = {
            "source_ip": "10.0.0.99",
            "destination_ip": "10.0.0.1",
            "port": 4444,          # Metasploit
            "protocol": "TCP",
            "payload": "",
            "bytes_transferred": 0,
        }
        result = engine.analyze(log)
        assert result.threat_level != ThreatLevel.CLEAN
        assert result.confidence > 0

    def test_large_transfer_flagged(self, engine):
        log = {
            "source_ip": "10.0.0.20",
            "destination_ip": "203.0.113.5",
            "port": 443,
            "protocol": "TCP",
            "payload": "",
            "bytes_transferred": 50_000_000,  # 50 MB
        }
        result = engine.analyze(log)
        assert result.threat_level != ThreatLevel.CLEAN

    def test_confidence_range(self, engine):
        log = {
            "source_ip": "185.220.101.2",
            "destination_ip": "10.0.0.1",
            "port": 4444,
            "protocol": "TCP",
            "payload": "1' OR '1'='1",
            "bytes_transferred": 100,
        }
        result = engine.analyze(log)
        assert 0.0 <= result.confidence <= 1.0


# ── Scan API endpoint tests ───────────────────────────────────────────────────
class TestScanEndpoint:
    def test_scan_single_clean_log(self, client):
        payload = {
            "logs": [
                {
                    "source_ip": "10.0.0.5",
                    "destination_ip": "10.0.0.1",
                    "port": 443,
                    "protocol": "TCP",
                    "payload": "GET /health HTTP/1.1",
                }
            ]
        }
        r = client.post("/scan", json=payload)
        assert r.status_code == 200
        body = r.json()
        assert body["total_logs"] == 1
        assert "scan_id" in body
        assert "results" in body
        assert len(body["results"]) == 1

    def test_scan_detects_threat(self, client):
        payload = {
            "logs": [
                {
                    "source_ip": "185.220.101.1",
                    "destination_ip": "10.0.0.1",
                    "port": 80,
                    "protocol": "TCP",
                    "payload": "POST /login HTTP/1.1",
                }
            ]
        }
        r = client.post("/scan", json=payload)
        assert r.status_code == 200
        body = r.json()
        assert body["threats_detected"] >= 1

    def test_scan_batch_logs(self, client):
        logs = [
            {
                "source_ip": f"10.0.0.{i}",
                "destination_ip": "10.0.0.1",
                "port": 80,
                "protocol": "TCP",
                "payload": "GET / HTTP/1.1",
            }
            for i in range(1, 51)
        ]
        r = client.post("/scan", json={"logs": logs})
        assert r.status_code == 200
        assert r.json()["total_logs"] == 50

    def test_scan_empty_logs_rejected(self, client):
        r = client.post("/scan", json={"logs": []})
        assert r.status_code == 422

    def test_scan_invalid_port_rejected(self, client):
        r = client.post(
            "/scan",
            json={
                "logs": [
                    {
                        "source_ip": "10.0.0.1",
                        "destination_ip": "10.0.0.2",
                        "port": 99999,  # invalid
                        "protocol": "TCP",
                    }
                ]
            },
        )
        assert r.status_code == 422

    def test_scan_returns_summary(self, client):
        r = client.post(
            "/scan",
            json={
                "logs": [
                    {
                        "source_ip": "10.0.0.1",
                        "destination_ip": "10.0.0.2",
                        "port": 443,
                        "protocol": "TCP",
                    }
                ]
            },
        )
        body = r.json()
        summary = body["summary"]
        assert all(k in summary for k in ("clean", "low", "medium", "high", "critical"))

    def test_simulate_endpoint(self, client):
        r = client.get("/threats/simulate")
        assert r.status_code == 200
        logs = r.json()["logs"]
        assert len(logs) == 20
        assert "source_ip" in logs[0]
