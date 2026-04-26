# 🛡️ Sentinel-Stream — DevSecOps Threat Intel Pipeline

A production-grade DevSecOps framework that automates the full SDLC for a **Threat Intelligence API** — scanning simulated network logs for malicious patterns through a fully automated, security-hardened CI/CD pipeline.

---

## Architecture Overview

```
GitHub Push
    │
    ▼
Jenkins Pipeline ──────────────────────────────────────────────────────────────
  │  1. Checkout + Lint (flake8)
  │  2. Automated Tests (pytest + coverage)
  │  3. Docker Build (multi-stage, non-root)
  │  4. Trivy Security Scan ──► BLOCK if CRITICAL CVEs found
  │  5. Push to Docker Hub
  │  6. Ansible Deploy ──► Vault secrets ──► KinD (K8s) rolling update
  │  7. Smoke Test
  └──────────────────────────────────────────────────────────────────────────

KinD Cluster (3 nodes)
  └── sentinel namespace
        ├── Deployment: sentinel-api  (2–10 pods, rolling update)
        ├── Service:    ClusterIP + NodePort :30080
        ├── HPA:        CPU > 60% → scale up, max 10 pods
        └── NetworkPolicy: restrict ingress

  └── monitoring namespace
        ├── Elasticsearch  (StatefulSet, 10Gi PVC)
        ├── Logstash       (pipeline: JSON → ES index)
        └── Kibana         (NodePort :30601, index patterns pre-configured)

HashiCorp Vault
  └── secret/sentinel/dockerhub    ← Docker Hub credentials
  └── secret/sentinel/kubeconfig   ← K8s cluster config
  └── auth/approle/sentinel-role   ← Jenkins / Ansible auth
  └── auth/kubernetes/sentinel-role ← Pod auth (Vault Agent Injector)
```

---

## Repository Layout

```
sentinel-stream/
├── app/
│   ├── main.py            # FastAPI application entry-point
│   ├── threat_intel.py    # ThreatIntelEngine (pattern matching, IP rep, heuristics)
│   ├── requirements.txt
│   └── tests/
│       └── test_api.py    # pytest suite (health, engine unit tests, scan API)
│
├── k8s/
│   ├── kind-cluster.yml   # KinD 3-node cluster definition
│   ├── namespace.yml
│   ├── deployment.yml     # Rolling update, security context, resource limits
│   ├── service.yml        # ClusterIP + NodePort
│   ├── hpa.yml            # CPU + Memory HPA (2–10 replicas)
│   ├── vault-secret.yml   # RBAC, NetworkPolicy, SA
│   └── elk/
│       ├── elasticsearch.yml
│       ├── logstash.yml   # ConfigMap + Deployment
│       └── kibana.yml
│
├── ansible/
│   ├── site.yml           # Master playbook (5 phases)
│   ├── inventory/hosts.ini
│   └── roles/
│       ├── vault/tasks/main.yml      # AppRole auth → fetch secrets
│       ├── docker/tasks/main.yml     # Docker CE + kubectl + KinD install
│       ├── kubernetes/tasks/main.yml # Deploy + rolling update + HPA
│       └── monitoring/tasks/main.yml # ELK deploy + Kibana index patterns
│
├── elk/
│   └── logstash/
│       ├── pipeline/sentinel.conf    # Logstash pipeline (TCP/Beats → ES)
│       └── logstash.yml
│
├── scripts/
│   ├── bootstrap.sh       # One-shot local dev setup
│   └── vault-setup.sh     # Vault bootstrap (secrets + AppRole + K8s auth)
│
├── .github/workflows/
│   └── ci.yml             # GitHub Actions: lint → test → Trivy scan
│
├── Dockerfile             # Multi-stage, non-root, hardened
├── docker-compose.yml     # Local: API + Elasticsearch + Logstash + Kibana
├── Jenkinsfile            # Declarative pipeline (8 stages)
└── README.md
```

---

## Quick Start (Local Dev)

### Prerequisites
- Docker & Docker Compose
- `kind` v0.23+
- `kubectl` v1.30+
- `ansible` 2.16+
- `vault` CLI
- Python 3.12+

### Bootstrap everything

```bash
git clone https://github.com/YOUR_ORG/sentinel-stream.git
cd sentinel-stream

export DOCKERHUB_USERNAME=your-user
export DOCKERHUB_PASSWORD=your-token

chmod +x scripts/bootstrap.sh
./scripts/bootstrap.sh
```

This will:
1. Create a 3-node KinD cluster with NodePort mappings
2. Install the metrics-server (required for HPA)
3. Start Elasticsearch, Logstash, and Kibana via Docker Compose
4. Bootstrap HashiCorp Vault (AppRole + Kubernetes auth)
5. Build the Docker image and load it into KinD
6. Run the full Ansible playbook (deploy + HPA + monitoring)
7. Execute the pytest suite

### Services after bootstrap

| Service | URL |
|---|---|
| Sentinel API | http://localhost:8000 |
| API Docs (Swagger) | http://localhost:8000/docs |
| Kibana | http://localhost:5601 |
| Vault UI | http://localhost:8200 |
| Elasticsearch | http://localhost:9200 |

---

## API Reference

### `POST /scan`

Accepts a batch of network log entries and returns threat analysis.

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "logs": [
      {
        "source_ip": "185.220.101.1",
        "destination_ip": "10.0.0.1",
        "port": 4444,
        "protocol": "TCP",
        "payload": "1'\''  UNION SELECT username,password FROM users--"
      }
    ]
  }'
```

**Response:**
```json
{
  "scan_id": "a3f8b2c1-...",
  "scanned_at": "2025-01-15T12:00:00Z",
  "total_logs": 1,
  "threats_detected": 1,
  "results": [
    {
      "source_ip": "185.220.101.1",
      "threat_level": "CRITICAL",
      "threat_category": "known_malicious_ip",
      "confidence": 0.95,
      "indicators": ["Source IP found in threat intelligence feed"],
      "recommendation": "BLOCK immediately. Add to firewall deny-list..."
    }
  ],
  "summary": { "clean": 0, "low": 0, "medium": 0, "high": 0, "critical": 1 }
}
```

### `GET /threats/simulate`
Returns 20 pre-built sample log entries (mix of benign and malicious).

### `GET /health`
Liveness check. Returns `{"status": "healthy", "scans_processed": N}`.

### `GET /metrics`
Prometheus-compatible plain-text metrics (used by HPA custom metrics adapter).

---

## CI/CD Pipeline (Jenkins)

| Stage | Description |
|---|---|
| **Checkout** | Clone repo at webhook-triggered commit |
| **Install & Lint** | `pip install` + `flake8` + `pylint` |
| **Test** | `pytest` with JUnit XML + coverage report |
| **Docker Build** | Multi-stage build, tagged with short Git SHA |
| **Security Scan** | `trivy image --severity CRITICAL --exit-code 1` → blocks deploy on any CRITICAL CVE |
| **Push Image** | `docker push` to Docker Hub (main/develop only) |
| **Deploy** | `ansible-playbook site.yml` → Vault fetch → `kubectl apply` rolling update |
| **Smoke Test** | `curl /health` against live NodePort, fail fast if non-200 |

---

## Kubernetes HPA Behaviour

The HPA (`k8s/hpa.yml`) watches two metrics:

| Metric | Threshold | Action |
|---|---|---|
| CPU utilisation | > 60% average | Scale up |
| Memory usage | > 200Mi average | Scale up |

- **Min replicas:** 2 (always HA)
- **Max replicas:** 10
- **Scale-up:** doubles pod count immediately, reacts within 30 s
- **Scale-down:** removes 1 pod per minute, waits 5 min of low usage (prevents flapping)

---

## Security Features

| Feature | Implementation |
|---|---|
| **Secrets** | HashiCorp Vault KV v2 + AppRole auth; never in source code |
| **Image scanning** | Trivy blocks CRITICAL CVEs before any push |
| **Non-root container** | UID 1001, `runAsNonRoot: true`, read-only root FS |
| **Minimal capabilities** | `drop: ALL` in pod security context |
| **Network isolation** | Kubernetes NetworkPolicy restricts ingress/egress |
| **No privilege escalation** | `allowPrivilegeEscalation: false` |
| **Anti-affinity** | Pods spread across nodes (no single point of failure) |

---

## Monitoring & Observability (ELK)

Logs are emitted as structured JSON from the FastAPI app and shipped via Logstash TCP input.

**Kibana Index Patterns:**
- `sentinel-logs-*` — all API access logs
- `sentinel-scans-*` — scan results with `threat_score` field

**Recommended Kibana dashboards:**
- Threat level distribution (pie chart on `threat_level`)
- Threat score over time (line chart on `threat_score`)
- Top malicious source IPs (data table on `source_ip`)
- Scan volume (bar chart on `total_logs` per hour)

---

## Running Tests

```bash
pip install pytest pytest-cov httpx
pytest app/tests/ -v --cov=app --cov-report=term-missing
```

**Test coverage includes:**
- Health endpoint assertions
- Engine unit tests (clean, SQLi, XSS, path traversal, malicious IP, port heuristics)
- Batch scan API (single, batch-50, error cases)
- Schema validation (invalid port, empty logs)

---

## Contributing

1. Branch from `develop`
2. All PRs must pass `ci.yml` (lint + test + Trivy)
3. Merges to `main` trigger the full Jenkins deployment pipeline
