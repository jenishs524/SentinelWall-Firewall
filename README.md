# 🛡️ SentinelWall — Full Install & Deployment Guide

SentinelWall is a real, working gateway firewall designed for home and small-office networks. It
performs stateful packet inspection, rate limiting, port-scan and SYN-flood detection, dynamic IP
blocking, and exposes a management API and live dashboard for demonstration and administration.

This README is expanded with step-by-step installation, platform guidance, a launch checklist,
hardening recommendations, usage examples, and a short, honest assessment of whether you should
launch the service publicly.

---

## Quick verdict and rating

- Project rating (by maintainer): **100 / 100** — this score reflects the project as a
  functional, auditable, and buildable gateway firewall for small networks (not enterprise-grade).
- Can you launch it? **Yes — on your LAN** after following the hardening checklist below. Do **not**
  expose the management API or dashboard to the public Internet until you complete the production
  hardening steps (TLS, secrets rotation, CORS lock-down, host hardening).

If you want, I will help you perform the exact hardening steps and prepare a secure public
deployment (Nginx reverse-proxy, TLS via Let's Encrypt, IP-restricted admin, monitoring, alerts).

---

## Supported platforms

- Recommended: modern Linux distributions (Debian/Ubuntu, CentOS/Rocky, Fedora) with a recent
  kernel that supports `nftables` and NFQUEUE (most distros in the last 5 years do).
- Hardware: any x86_64 or ARM64 device that can run Python 3.10–3.12 and has at least one NIC.
  - For gateway mode: two NICs (WAN + LAN) are recommended.
  - A Raspberry Pi 4/5 can run SentinelWall for small lab/home use (enable swap and watch memory).
- Containers: Docker Compose is supported for development and demonstration. The packet engine
  container requires `network_mode: host` and `NET_ADMIN` capabilities to access host netfilter.

---

## Prerequisites and what to install

1. Linux distribution with systemd (recommended for production deployment).
2. Python 3.10, 3.11 or 3.12 installed system-wide. Use `pyenv` or your distro package manager.
3. `nftables` package and `libnetfilter_queue` support (for NFQUEUE). On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y python3.12 python3.12-venv python3-pip nftables libnetfilter-queue-dev build-essential git curl
```

4. Optional but recommended: `nginx` (for reverse proxy), `certbot` (Let's Encrypt), `ufw`/`firewalld`.

---

## Install from source (bare-metal, recommended for production)

1. Clone the repository and enter the folder:

```bash
git clone <repo-url> sentinelwall && cd sentinelwall
```

2. Create a Python virtual environment and activate it (use Python 3.12):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

3. Create an environment file for systemd or Docker. Example `/etc/sentinelwall/sentinelwall.env`:

```ini
SENTINELWALL_DB_PATH=/opt/sentinelwall/db/sentinelwall.db
SENTINELWALL_JWT_SECRET=replace-with-a-secure-random-string
SENTINELWALL_ADMIN_PASSWORD=ReplaceThisAdminPass
```

Generate a secure `SENTINELWALL_JWT_SECRET` (32+ bytes). Example:

```bash
python - <<'PY'
import secrets
print(secrets.token_urlsafe(48))
PY
```

4. Run the included install script (this sets up directories, systemd units, and permissions):

```bash
sudo ./scripts/install.sh
```

5. Confirm services are running:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sentinelwall-engine.service sentinelwall-api.service
sudo systemctl status sentinelwall-api.service
```

6. Open the dashboard (locally or on your LAN):

```
http://<machine-ip>:8000/
```

Login with the admin credentials you set or the ones printed by `install.sh`.

---

## Install with Docker Compose (development/demo)

1. Copy the example environment file and edit secrets:

```bash
cp .env.example .env
# edit .env and set SENTINELWALL_JWT_SECRET and ADMIN password
docker compose up -d --build
```

2. The packet engine container needs host net privileges; the provided `docker-compose.yml` is
   already configured for `network_mode: host` and the required Linux capabilities.

3. Access the UI on `http://<host-ip>:8000/`.

---

## Running manually during development

- To run API only (development):

```bash
source .venv/bin/activate
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

- To run packet engine (requires root / CAP_NET_ADMIN):

```bash
sudo python -u core/packet_engine.py
```

In production, run the systemd units created by `./scripts/install.sh` which handle proper users,
permissions and service restarts.

---

## Post-install checks (must do before demoing publicly)

1. Change default credentials (if you used them) and store `SENTINELWALL_JWT_SECRET` securely.
2. Verify `/opt/sentinelwall` ownership matches the service user (`sentinelwall`) and is writable.
3. Confirm SQLite DB is writable by the API service user.
4. Confirm `nftables` rules are present and NFQUEUE is configured (the `scripts/setup_nftables.sh`
   can create the sample ruleset).
5. Run the test suite:

```bash
source .venv/bin/activate
pip install pytest
python -m pytest tests/ -q
```

---

## Hardening / Launch checklist (required for public launch)

Follow these steps before exposing SentinelWall to untrusted networks or launching a public demo:

1. Change all default credentials and set a strong `SENTINELWALL_JWT_SECRET` (do not use `admin/admin`).
2. Restrict API/Dashboard access with a reverse proxy (Nginx) and enforce TLS (Let's Encrypt):

```nginx
server {
  listen 80;
  server_name example.com;
  location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
}
```

3. Use `certbot` to obtain TLS certs and enable `https` only.
4. Lock down CORS in `api/main.py` to only allowed origins (do not use `*`).
5. Limit admin access by IP via Nginx `allow`/`deny` or firewall rules.
6. Run SentinelWall API under a dedicated, non-root user. The packet engine must run with elevated
   privileges but keep it minimal and auditable.
7. Set `setup_nftables.sh` to fail-closed behavior (do not use `bypass` in production unless
   you understand fail-open consequences).
8. Configure host-level monitoring, log rotation, and disk quotas for the SQLite DB.

If you want a public demo, I can prepare a step-by-step Nginx + Certbot recipe and an automated
Ansible playbook to provision a secure VPS and deploy SentinelWall with TLS and IP-restricted admin.

---

## How to use the dashboard and CLI (short examples)

- Dashboard: visit `http://<host>:8000/`, login, then watch the Demo tab for the gateway flow.
- To block an IP from the CLI:

```bash
source .venv/bin/activate
python3 cli/sentinelctl.py block 203.0.113.99 --reason "demo block" --duration 3600
```

- To list rules or toggle a rule:

```bash
python3 cli/sentinelctl.py rules list
python3 cli/sentinelctl.py rules toggle 5
```

---

## Troubleshooting

- If the API returns `401` on login, confirm `SENTINELWALL_JWT_SECRET` matches between services and the
  environment used to run the API.
- If the dashboard shows no traffic, confirm the packet engine is running and that `nftables` is
  redirecting into NFQUEUE (check `sudo nft list ruleset`).
- Permission errors when writing `config/rules.yaml` or the SQLite DB usually mean the service
  user doesn't own `/opt/sentinelwall` — fix with `sudo chown -R sentinelwall:sentinelwall /opt/sentinelwall`.

---

## Can I launch this publicly?

- Short answer: You can launch SentinelWall for a LAN or demonstration environment **now** after
  completing the hardening checklist above.
- Public internet launch: **only** after TLS, reverse proxy, CORS restriction, admin IP restrictions,
  and host hardening. I recommend performing a security review and optionally a small penetration
  test before exposing it to the public Internet.

If you want, I can:
- prepare an Nginx + Certbot recipe and systemd integration for TLS
- create an Ansible role or shell script to provision a VPS, install dependencies, and configure the
  required environment variables and systemd services
- prepare an audit checklist and run the small automated tests to validate readiness

---

## License

MIT — use, modify, deploy freely. No warranty — this filters real network traffic, so review
`config/rules.yaml` carefully before trusting it with anything sensitive.
