# SentinelWall Deployment Notes

This document explains quick deployment options for SentinelWall in a free, production-like setup.

1) Bare-metal (recommended for gateway use)

 - Run the installer as root:

```bash
sudo ./scripts/install.sh
```

 - Installer creates `/etc/sentinelwall/sentinelwall.env` and a self-signed cert at
   `/etc/sentinelwall/tls.crt` and `/etc/sentinelwall/tls.key`.

 - systemd units are installed at `/etc/systemd/system/` and the API will run under TLS by default.

2) Docker (development)

 - Copy `.env.example` to `.env` and set secrets.
 - Use `docker compose up -d --build` to start services. Packet engine must run with `network_mode: host` and `NET_ADMIN` capability to access NFQUEUE.

 - For a production-ish setup, use the provided overlay which adds an nginx reverse proxy
   that terminates TLS (expects certs at `/etc/sentinelwall/tls.crt` and `/etc/sentinelwall/tls.key`):

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

3) TLS and trusted certs

 - For production, replace `/etc/sentinelwall/tls.crt` and `/etc/sentinelwall/tls.key` with certs
   from your CA (Let's Encrypt via a reverse proxy is recommended).

4) CI

 - The repository includes a GitHub Actions workflow at `.github/workflows/ci.yml` that runs pytest on PRs.

5) Monitoring

 - The API exposes `/metrics` for Prometheus scraping and `/health` and `/readyz` for liveness/readiness probes.
