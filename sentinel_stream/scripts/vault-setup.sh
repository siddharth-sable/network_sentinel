#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  scripts/vault-setup.sh
#  Bootstraps HashiCorp Vault with secrets for Sentinel-Stream pipeline.
#  Run once after `vault server -dev` (or your production Vault init).
#
#  Usage:
#    export VAULT_ADDR='http://127.0.0.1:8200'
#    export VAULT_TOKEN='<root-token>'
#    ./scripts/vault-setup.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
echo "▶ Configuring Vault at ${VAULT_ADDR}"

# ── 1. Enable KV v2 secrets engine ───────────────────────────────────────────
echo "── Enabling KV v2 secrets engine at secret/ ──"
vault secrets enable -path=secret kv-v2 2>/dev/null || echo "   (already enabled)"

# ── 2. Store Docker Hub credentials ──────────────────────────────────────────
echo "── Storing Docker Hub credentials ──"
vault kv put secret/sentinel/dockerhub \
    username="${DOCKERHUB_USERNAME:?Set DOCKERHUB_USERNAME}" \
    password="${DOCKERHUB_PASSWORD:?Set DOCKERHUB_PASSWORD}"

# ── 3. Store Kubernetes kubeconfig ───────────────────────────────────────────
echo "── Storing Kubernetes kubeconfig ──"
KUBECONFIG_B64=$(kind get kubeconfig --name sentinel-cluster | base64 -w 0)
vault kv put secret/sentinel/kubeconfig \
    config="${KUBECONFIG_B64}"

# ── 4. Enable AppRole auth method ────────────────────────────────────────────
echo "── Enabling AppRole auth ──"
vault auth enable approle 2>/dev/null || echo "   (already enabled)"

# ── 5. Create policy for sentinel ────────────────────────────────────────────
echo "── Writing sentinel-policy ──"
vault policy write sentinel-policy - <<'EOF'
# Sentinel-Stream pipeline policy
path "secret/data/sentinel/*" {
  capabilities = ["read"]
}
path "secret/metadata/sentinel/*" {
  capabilities = ["list", "read"]
}
EOF

# ── 6. Create AppRole for Ansible/Jenkins ────────────────────────────────────
echo "── Creating sentinel AppRole ──"
vault write auth/approle/role/sentinel-role \
    token_policies="sentinel-policy" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=24h

ROLE_ID=$(vault read -field=role_id auth/approle/role/sentinel-role/role-id)
SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/sentinel-role/secret-id)

# ── 7. Enable Kubernetes auth for Vault Agent Injector ───────────────────────
echo "── Enabling Kubernetes auth method ──"
vault auth enable kubernetes 2>/dev/null || echo "   (already enabled)"

K8S_HOST=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.server}')
K8S_CA=$(kubectl get secret -n kube-system \
    $(kubectl get sa default -n kube-system -o jsonpath='{.secrets[0].name}') \
    -o jsonpath='{.data.ca\.crt}' 2>/dev/null || \
    kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')

vault write auth/kubernetes/config \
    kubernetes_host="${K8S_HOST}" \
    kubernetes_ca_cert="@<(echo ${K8S_CA} | base64 -d)"

vault write auth/kubernetes/role/sentinel-role \
    bound_service_account_names=sentinel-sa \
    bound_service_account_namespaces=sentinel \
    policies=sentinel-policy \
    ttl=1h

# ── 8. Output credentials (save these securely!) ─────────────────────────────
echo ""
echo "════════════════════════════════════════════════════"
echo " ✅ Vault bootstrap complete"
echo "════════════════════════════════════════════════════"
echo " VAULT_ROLE_ID  = ${ROLE_ID}"
echo " VAULT_SECRET_ID = ${SECRET_ID}"
echo ""
echo " Add these as Jenkins credentials:"
echo "   ID: vault-role-id    → ${ROLE_ID}"
echo "   ID: vault-secret-id  → ${SECRET_ID}"
echo "════════════════════════════════════════════════════"

# ── 9. Save to local .vault-creds (git-ignored!) ─────────────────────────────
cat > .vault-creds <<CREDS
VAULT_ROLE_ID=${ROLE_ID}
VAULT_SECRET_ID=${SECRET_ID}
CREDS
chmod 600 .vault-creds
echo " Credentials saved to .vault-creds (git-ignored)"
