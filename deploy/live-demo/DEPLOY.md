# Live Public Sandbox Deployment (`Render` / `Fly.io` + `eraykulkizaga.com`)

**TriageLedger** ships with a zero-database, security-hardened **Public Sandbox Demo Mode** (`PUBLIC_DEMO_MODE=true`) designed for safe public hosting behind HTTPS.

## Security Guarantees in Public Sandbox Mode
- `/v1/*` and `/metrics` are locked (`HTTP 403`) via `PublicDemoGuardMiddleware`.
- Only `/workbench` (HTML UI, self-hosted WOFF2 fonts, HITL demo decisions, Guardrail Lab, `goAML` SAR XML export), `/docs`, and `/healthz` are reachable.
- Zero external API keys or database credentials required (`LLM_PROVIDER=cassette`).
- Strict CSP (`default-src 'none'; font-src 'self'; frame-ancestors 'none'`), zero `.innerHTML`, `64 KB` request body cap (`413`), and sliding-window rate limits (`60` read/min, `15` write/min, `TRUST_PROXY_HEADERS=true` behind managed TLS proxy).
- Container runs as non-root `UID 10001`.

## Option A — 1-Click Docker Blueprint on Render (Free Tier)
1. Go to [Render Blueprints](https://dashboard.render.com/blueprints) and connect `ErayKulkizaga/TriageLedger`.
2. Render automatically detects [`render.yaml`](../../render.yaml) (Frankfurt region, `/healthz` probe, `PUBLIC_DEMO_MODE=true`).
3. Once deployed (e.g., `https://triageledger-demo.onrender.com`), optionally map a custom CNAME `demo.eraykulkizaga.com` in your DNS settings (do **not** host the backend on GitHub Pages — GitHub Pages is static-only; link to the live demo URL from `www.eraykulkizaga.com`).

## Option B — Local Docker Smoke Test
```bash
docker build -t triageledger:demo .
docker run --rm -p 8000:8000 triageledger:demo
# Open http://127.0.0.1:8000/workbench
```

## Portfolio Integration (`www.eraykulkizaga.com`)
Copy the ready-to-embed card snippet from [`eraykulkizaga-portfolio-card.html`](eraykulkizaga-portfolio-card.html) and update `https://triageledger-demo.onrender.com/workbench` with your deployed URL.
