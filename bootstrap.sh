#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  scripts/bootstrap.sh
#  One-shot local dev setup: KinD cluster + ELK + Vault + Sentinel API
#
#  Prerequisites: docker, kind, kubectl, ansible, vault CLI on PATH
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER_NAME="sentinel-cluster"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()  { echo -e "${GREEN}▶ $*${NC}"; }
warn()  { echo -e "${YELLOW}⚠ $*${NC}"; }

# ── 0. Pre-flight checks ──────────────────────────────────────────────────────
info "Checking prerequisites..."
for cmd in docker kind kubectl ansible vault; do
    command -v "$cmd" &>/dev/null || { echo "❌ '$cmd' not found on PATH"; exit 1; }
done
echo "   All prerequisites satisfied ✓"

# ── 1. KinD cluster ───────────────────────────────────────────────────────────
info "Setting up KinD cluster '${CLUSTER_NAME}'..."
if kind get clusters 2>/dev/null | grep -q "${CLUSTER_NAME}"; then
    warn "Cluster '${CLUSTER_NAME}' already exists, skipping creation."
else
    kind create cluster --config k8s/kind-cluster.yml --name "${CLUSTER_NAME}"
fi
kind get kubeconfig --name "${CLUSTER_NAME}" > /tmp/sentinel-kubeconfig
export KUBECONFIG=/tmp/sentinel-kubeconfig

# ── 2. Install metrics-server (required for HPA) ─────────────────────────────
info "Installing metrics-server..."
kubectl apply -f \
    https://github.com/kubernetes-sigs/metrics-server/releases/latest/download/components.yaml
kubectl patch deployment metrics-server -n kube-system \
    --type=json \
    -p='[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--kubelet-insecure-tls"}]'

# ── 3. Docker Compose: Vault + ELK (local dev) ────────────────────────────────
info "Starting Docker Compose stack (Vault + ELK)..."
docker compose up -d elasticsearch logstash kibana
echo "   Waiting 30 s for Elasticsearch to initialise..."
sleep 30

# ── 4. Start Vault in dev mode (separate terminal recommended) ────────────────
info "Starting Vault dev server (background)..."
vault server -dev -dev-root-token-id="root" &>/tmp/vault.log &
VAULT_PID=$!
sleep 3
export VAULT_ADDR='http://127.0.0.1:8200'
export VAULT_TOKEN='root'

# ── 5. Bootstrap Vault secrets ────────────────────────────────────────────────
info "Bootstrapping Vault secrets..."
DOCKERHUB_USERNAME="${DOCKERHUB_USERNAME:-your-dockerhub-user}" \
DOCKERHUB_PASSWORD="${DOCKERHUB_PASSWORD:-your-dockerhub-token}" \
    bash scripts/vault-setup.sh

# ── 6. Build Docker image ─────────────────────────────────────────────────────
info "Building Sentinel-Stream Docker image..."
docker build -t sentinel-stream:dev --target runtime .

# ── 7. Load image into KinD ───────────────────────────────────────────────────
info "Loading image into KinD cluster..."
kind load docker-image sentinel-stream:dev --name "${CLUSTER_NAME}"

# ── 8. Run Ansible deploy ─────────────────────────────────────────────────────
info "Running Ansible deployment playbook..."
ansible-playbook ansible/site.yml \
    -i ansible/inventory/hosts.ini \
    --extra-vars "image_tag=dev docker_hub_user=local vault_addr=${VAULT_ADDR}" \
    -v

# ── 9. Run test suite ─────────────────────────────────────────────────────────
info "Running test suite..."
pip install -q pytest pytest-cov httpx
pytest app/tests/ -v --tb=short

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
echo -e "${GREEN} ✅ Sentinel-Stream bootstrap complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
echo " API:    http://localhost:8000"
echo " Docs:   http://localhost:8000/docs"
echo " Kibana: http://localhost:5601"
echo " Vault:  http://localhost:8200  (token: root)"
echo ""
echo " Simulate threats:"
echo "   curl http://localhost:8000/threats/simulate | \\"
echo "     curl -X POST http://localhost:8000/scan -H 'Content-Type: application/json' -d @-"
echo ""
