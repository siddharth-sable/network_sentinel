"""
ThreatIntelEngine — pattern matching, IP reputation, and heuristic analysis.
"""

import re
import random
from enum import Enum
from typing import List, Optional, Dict
from pydantic import BaseModel


# ── Threat taxonomy ───────────────────────────────────────────────────────────
class ThreatLevel(str, Enum):
    CLEAN = "CLEAN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatCategory(str, Enum):
    NONE = "none"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    BRUTE_FORCE = "brute_force"
    PORT_SCAN = "port_scan"
    DATA_EXFILTRATION = "data_exfiltration"
    MALWARE_C2 = "malware_c2"
    DDOS = "ddos"
    KNOWN_MALICIOUS_IP = "known_malicious_ip"


class ThreatResult(BaseModel):
    source_ip: str
    destination_ip: str
    port: int
    protocol: str
    threat_level: ThreatLevel
    threat_category: ThreatCategory
    confidence: float  # 0.0 – 1.0
    indicators: List[str]
    recommendation: str


# ── Known malicious IPs (simulated threat feed) ───────────────────────────────
MALICIOUS_IP_FEED: set = {
    "185.220.101.1", "185.220.101.2", "192.42.116.16", "198.96.155.3",
    "204.85.191.30", "23.129.64.190", "45.142.212.100", "77.247.181.163",
    "89.234.157.254", "91.108.4.1", "95.142.46.35", "104.244.76.13",
}

# ── Payload signatures ────────────────────────────────────────────────────────
SIGNATURES: Dict[ThreatCategory, List[re.Pattern]] = {
    ThreatCategory.SQL_INJECTION: [
        re.compile(r"(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table)", re.I),
        re.compile(r"(--\s|;\s*--|\bor\b\s+['\d]+=\s*['\d]+)", re.I),
        re.compile(r"(exec\s*\(|xp_cmdshell|sp_executesql)", re.I),
    ],
    ThreatCategory.XSS: [
        re.compile(r"(<script[\s>]|javascript:|onerror\s*=|onload\s*=)", re.I),
        re.compile(r"(alert\s*\(|document\.cookie|window\.location)", re.I),
    ],
    ThreatCategory.PATH_TRAVERSAL: [
        re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%252e)", re.I),
        re.compile(r"(/etc/passwd|/etc/shadow|/windows/system32)", re.I),
    ],
    ThreatCategory.COMMAND_INJECTION: [
        re.compile(r"(;\s*(ls|cat|wget|curl|nc|bash|sh)\b)", re.I),
        re.compile(r"(\|\s*(cat|bash|sh|python|perl|ruby)\b)", re.I),
        re.compile(r"(`[^`]+`|\$\([^)]+\))", re.I),
    ],
    ThreatCategory.DATA_EXFILTRATION: [
        re.compile(r"(base64|gzip|deflate).*\.(exe|zip|7z|tar)", re.I),
        re.compile(r"content-disposition.*attachment.*filename", re.I),
    ],
    ThreatCategory.MALWARE_C2: [
        re.compile(r"(beacon|checkin|heartbeat|c2|command.and.control)", re.I),
        re.compile(r"(POST\s+/[a-z0-9]{8,}\s+HTTP)", re.I),  # random-looking endpoints
    ],
}

# ── Suspicious ports ──────────────────────────────────────────────────────────
SUSPICIOUS_PORTS: Dict[int, str] = {
    4444: "Metasploit default listener",
    1337: "Common backdoor port",
    31337: "Back Orifice / elite hacker port",
    12345: "NetBus trojan",
    27374: "SubSeven trojan",
    65535: "Suspicious high port",
    6667: "IRC (often used by botnets)",
    6697: "IRC over TLS (botnet C2)",
    9001: "Tor OR port",
    9050: "Tor SOCKS proxy",
    9051: "Tor control port",
}

BRUTE_FORCE_PORTS: set = {22, 23, 21, 3389, 5900, 1433, 3306, 5432}


class ThreatIntelEngine:
    """
    Multi-stage analysis pipeline:
      1. IP reputation check
      2. Port-based heuristics
      3. Payload signature matching
      4. Confidence scoring
      5. Recommendation generation
    """

    def analyze(self, log: dict) -> ThreatResult:
        indicators: List[str] = []
        matched_category = ThreatCategory.NONE
        confidence = 0.0

        src_ip = log.get("source_ip", "")
        dst_ip = log.get("destination_ip", "")
        port = log.get("port", 0)
        payload = log.get("payload", "") or ""
        protocol = log.get("protocol", "TCP")
        bytes_xfer = log.get("bytes_transferred", 0) or 0

        # Stage 1: IP reputation
        if src_ip in MALICIOUS_IP_FEED:
            indicators.append(f"Source IP {src_ip} found in threat intelligence feed")
            matched_category = ThreatCategory.KNOWN_MALICIOUS_IP
            confidence = max(confidence, 0.95)

        # Stage 2: Suspicious port
        if port in SUSPICIOUS_PORTS:
            indicators.append(f"Port {port}: {SUSPICIOUS_PORTS[port]}")
            confidence = max(confidence, 0.70)
            if matched_category == ThreatCategory.NONE:
                matched_category = ThreatCategory.PORT_SCAN

        if port in BRUTE_FORCE_PORTS and bytes_xfer > 0 and bytes_xfer < 512:
            indicators.append(f"Small payload on auth port {port} — possible brute-force")
            confidence = max(confidence, 0.65)
            if matched_category == ThreatCategory.NONE:
                matched_category = ThreatCategory.BRUTE_FORCE

        # Stage 3: Payload signature scanning
        for category, patterns in SIGNATURES.items():
            for pattern in patterns:
                if pattern.search(payload):
                    indicators.append(
                        f"Payload matches {category.value} signature: {pattern.pattern[:60]}"
                    )
                    confidence = max(confidence, 0.88)
                    matched_category = category
                    break

        # Stage 4: Large transfer heuristic (possible exfiltration)
        if bytes_xfer > 10_000_000:  # > 10 MB
            indicators.append(f"Unusually large data transfer: {bytes_xfer:,} bytes")
            confidence = max(confidence, 0.55)
            if matched_category == ThreatCategory.NONE:
                matched_category = ThreatCategory.DATA_EXFILTRATION

        # Stage 5: Threat level mapping
        level = self._score_to_level(confidence, matched_category)
        recommendation = self._recommend(level, matched_category, src_ip, port)

        return ThreatResult(
            source_ip=src_ip,
            destination_ip=dst_ip,
            port=port,
            protocol=protocol,
            threat_level=level,
            threat_category=matched_category,
            confidence=round(confidence, 3),
            indicators=indicators,
            recommendation=recommendation,
        )

    @staticmethod
    def _score_to_level(confidence: float, category: ThreatCategory) -> ThreatLevel:
        if confidence == 0.0:
            return ThreatLevel.CLEAN
        if category == ThreatCategory.KNOWN_MALICIOUS_IP or confidence >= 0.90:
            return ThreatLevel.CRITICAL
        if confidence >= 0.75:
            return ThreatLevel.HIGH
        if confidence >= 0.55:
            return ThreatLevel.MEDIUM
        return ThreatLevel.LOW

    @staticmethod
    def _recommend(
        level: ThreatLevel, category: ThreatCategory, src_ip: str, port: int
    ) -> str:
        if level == ThreatLevel.CLEAN:
            return "No action required."
        if level == ThreatLevel.CRITICAL:
            return (
                f"BLOCK immediately. Add {src_ip} to firewall deny-list. "
                "Isolate destination host and initiate incident response."
            )
        if level == ThreatLevel.HIGH:
            return (
                f"Throttle and inspect traffic from {src_ip}. "
                f"Category: {category.value}. Review related logs within ±10 min window."
            )
        if level == ThreatLevel.MEDIUM:
            return (
                f"Flag for analyst review. Apply rate-limiting on port {port}. "
                "Monitor for pattern escalation."
            )
        return "Log for trend analysis. No immediate action required."


# ── Sample log generator for /threats/simulate ───────────────────────────────
SAMPLE_PAYLOADS = [
    "GET /index.html HTTP/1.1",
    "POST /api/login HTTP/1.1",
    "GET /admin/../../etc/passwd HTTP/1.1",            # path traversal
    "GET /search?q=1' OR '1'='1 HTTP/1.1",            # SQLi
    "POST /comment HTTP/1.1 <script>alert(1)</script>",# XSS
    "GET /beacon/a3f8b2c1 HTTP/1.1",                   # C2 beacon
    "POST /upload HTTP/1.1",
    "GET /shell.php?cmd=cat+/etc/passwd HTTP/1.1",     # RCE
    "GET /dashboard HTTP/1.1",
    "DELETE /api/users/1 HTTP/1.1",
]

SAMPLE_IPS_CLEAN = [
    "10.0.0.10", "10.0.0.11", "172.16.1.5", "192.168.10.20", "192.168.50.100"
]
SAMPLE_IPS_MALICIOUS = list(MALICIOUS_IP_FEED)[:4]
ALL_IPS = SAMPLE_IPS_CLEAN + SAMPLE_IPS_MALICIOUS


def generate_sample_logs(n: int = 20) -> list:
    logs = []
    for _ in range(n):
        is_malicious = random.random() < 0.3
        src = random.choice(SAMPLE_IPS_MALICIOUS if is_malicious else SAMPLE_IPS_CLEAN)
        logs.append(
            {
                "source_ip": src,
                "destination_ip": "10.0.0.1",
                "port": random.choice([80, 443, 22, 8080, 4444, 3306]),
                "protocol": random.choice(["TCP", "UDP"]),
                "payload": random.choice(SAMPLE_PAYLOADS),
                "bytes_transferred": random.randint(100, 15_000_000),
                "timestamp": "2025-01-15T12:00:00Z",
            }
        )
    return logs
