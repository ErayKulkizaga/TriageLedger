# Kubernetes Quickstart (`kind` / `k3s` + Helm v3)

Deploy **TriageLedger** (API + optional Apache Kafka Transactional Outbox Relay worker) to a local `kind` or `k3s` cluster with hardened non-root containers, read-only root filesystem, HPA, and liveness/readiness probes.

## 1. Create a Local `kind` Cluster & Load Image

```bash
kind create cluster --name triageledger
docker build -t triageledger:local .
kind load docker-image triageledger:local --name triageledger
```

*(On `k3s`, import the image via `docker save triageledger:local | sudo k3s ctr images import -`.)*

## 2. Install via Helm (Public Demo Sandbox Mode)

```bash
helm upgrade --install triageledger deploy/helm/triageledger \
  --namespace triageledger --create-namespace \
  --set image.repository=triageledger \
  --set image.tag=local \
  --set image.pullPolicy=Never \
  --set env.PUBLIC_DEMO_MODE=true \
  --set autoscaling.enabled=false \
  --set replicaCount=1
```

## 3. Port-Forward & Open Compliance Workbench

```bash
kubectl -n triageledger port-forward svc/triageledger 8000:8000
# Open http://127.0.0.1:8000/workbench
```

## 4. Enable PostgreSQL + Apache Kafka Outbox Relay Worker

Create a Kubernetes Secret for database credentials (never commit secrets into `values.yaml`):

```bash
kubectl -n triageledger create secret generic triageledger-secrets \
  --from-literal=DATABASE_URL='postgresql+asyncpg://ledger_app:<password>@postgres:5432/triageledger' \
  --from-literal=AGENT_RO_DATABASE_URL='postgresql+asyncpg://agent_ro:<password>@postgres:5432/triageledger'

helm upgrade --install triageledger deploy/helm/triageledger \
  --namespace triageledger \
  --set existingSecret=triageledger-secrets \
  --set env.KAFKA_BOOTSTRAP_SERVERS=kafka:9092 \
  --set outboxWorker.enabled=true
```

## 5. Render & Validate Manifests Offline

```bash
helm lint deploy/helm/triageledger
helm template triageledger deploy/helm/triageledger --set outboxWorker.enabled=true
```
