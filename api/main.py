"""
SentinelWall - Management API
FastAPI backend serving: auth, rule CRUD, traffic logs, security events,
blocked-IP management, live stats, and a WebSocket feed for the dashboard.
"""
import os
import sys
import json
import asyncio
import yaml
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from sqlalchemy import func, desc, text
from sqlalchemy.orm import Session

from db.database import SessionLocal, init_db, get_session
from db.models import TrafficLog, SecurityEvent, BlockedIP, User, RuleAuditLog
from api.auth import (
    hash_password, verify_password, create_access_token,
    get_current_user, require_role,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_PATH = os.path.join(BASE_DIR, "config", "rules.yaml")

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _ensure_default_admin()
    yield


app = FastAPI(title="SentinelWall API", version="1.0.0", lifespan=lifespan)

# Prometheus metrics for deployability and monitoring.
sentinelwall_up = Gauge("sentinelwall_up", "SentinelWall service is up")
sentinelwall_up.set(1)
sentinelwall_http_requests_total = Counter(
    "sentinelwall_http_requests_total",
    "Total HTTP requests handled by SentinelWall",
    labelnames=("method", "endpoint", "status"),
)
sentinelwall_http_request_duration_seconds = Histogram(
    "sentinelwall_http_request_duration_seconds",
    "HTTP request latency in seconds",
    labelnames=("method", "endpoint"),
)

# CORS: defaults to LAN-only origins. Override with SENTINELWALL_CORS_ORIGINS
# (comma-separated) if your dashboard is served from elsewhere.
_cors_env = os.environ.get("SENTINELWALL_CORS_ORIGINS")
_allowed_origins = (
    [o.strip() for o in _cors_env.split(",")] if _cors_env
    else ["http://localhost:8000", "http://127.0.0.1:8000"]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    start = datetime.now(timezone.utc)
    response = await call_next(request)
    route = request.url.path
    method = request.method
    status = str(response.status_code)
    sentinelwall_http_requests_total.labels(method=method, endpoint=route, status=status).inc()
    duration = (datetime.now(timezone.utc) - start).total_seconds()
    sentinelwall_http_request_duration_seconds.labels(method=method, endpoint=route).observe(duration)
    return response


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "sentinelwall",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/readyz")
def readyz():
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        rules_ok = os.path.exists(RULES_PATH)
        if not rules_ok:
            raise HTTPException(status_code=503, detail="Rules file missing")
        return {
            "status": "ready",
            "service": "sentinelwall",
            "database": "ok",
            "rules_file": RULES_PATH,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Service not ready: {exc}") from exc
    finally:
        db.close()


@app.get("/version")
def version():
    return {
        "service": "sentinelwall",
        "version": "1.1.0",
        "api_version": "v1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _ensure_default_admin():
    db = SessionLocal()
    try:
        if not db.query(User).filter_by(username="admin").first():
            default_pw = os.environ.get("SENTINELWALL_ADMIN_PASSWORD", "changeme123!")
            db.add(User(username="admin", password_hash=hash_password(default_pw), role="admin"))
            db.commit()
            print(f"[SentinelWall] Created default admin user (username=admin). "
                  f"{'Password set from SENTINELWALL_ADMIN_PASSWORD env var.' if 'SENTINELWALL_ADMIN_PASSWORD' in os.environ else 'DEFAULT PASSWORD IS changeme123! -- CHANGE IT IMMEDIATELY.'}")
    finally:
        db.close()


# ---------------------------------------------------------------- Schemas

class LoginRequest(BaseModel):
    username: str
    password: str


class RuleIn(BaseModel):
    id: int
    name: str
    src: str | list = "any"
    dst: str | list = "any"
    port: int | list | None = None
    proto: str = "any"
    direction: str | None = None
    state: list | None = None
    action: str
    max_rate: str | None = None
    enabled: bool = True


class BlockIPRequest(BaseModel):
    ip_address: str
    reason: str = "Manually blocked via API"
    duration_seconds: int | None = None


# ---------------------------------------------------------------- Auth

from core.rate_limiter import RateLimiter

# Brute-force protection: max 5 login attempts per source IP per 5 minutes.
_login_limiter = RateLimiter(max_connections_per_window=5, window_seconds=300, syn_flood_threshold=999999)


@app.post("/api/auth/login")
def login(req: LoginRequest, request: "Request", db: Session = Depends(get_session)):
    client_ip = request.client.host if request.client else "unknown"
    if not _login_limiter.allow_connection(client_ip):
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")

    user = db.query(User).filter_by(username=req.username).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(user.username, user.role)
    return {"access_token": token, "token_type": "bearer", "role": user.role}


# ---------------- Admin user management (requires admin role) -----------------


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "viewer"


@app.get("/api/admin/users")
def list_users(user=Depends(require_role("admin")), db: Session = Depends(get_session)):
    rows = db.query(User).order_by(User.created_at).all()
    return [{"id": r.id, "username": r.username, "role": r.role, "created_at": r.created_at.isoformat()} for r in rows]


@app.post("/api/admin/users")
def create_user(payload: CreateUserRequest, user=Depends(require_role("admin")), db: Session = Depends(get_session)):
    if db.query(User).filter_by(username=payload.username).first():
        raise HTTPException(status_code=400, detail="User already exists")
    new = User(username=payload.username, password_hash=hash_password(payload.password), role=payload.role)
    db.add(new)
    db.commit()
    return {"status": "created", "user": {"id": new.id, "username": new.username, "role": new.role}}


@app.put("/api/admin/users/{user_id}/role")
def update_user_role(user_id: int, payload: dict, user=Depends(require_role("admin")), db: Session = Depends(get_session)):
    u = db.query(User).filter_by(id=user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    new_role = payload.get("role")
    if not new_role:
        raise HTTPException(status_code=400, detail="Missing role")
    u.role = new_role
    db.commit()
    return {"status": "updated", "user": {"id": u.id, "username": u.username, "role": u.role}}


@app.delete("/api/admin/users/{user_id}")
def delete_user(user_id: int, user=Depends(require_role("admin")), db: Session = Depends(get_session)):
    u = db.query(User).filter_by(id=user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(u)
    db.commit()
    return {"status": "deleted"}


# ---------------------------------------------------------------- Rules (CRUD)

def _load_rules() -> dict:
    with open(RULES_PATH) as f:
        return yaml.safe_load(f) or {"rules": []}


def _save_rules(data: dict):
    with open(RULES_PATH, "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)


@app.get("/api/rules")
def list_rules(user=Depends(get_current_user)):
    return _load_rules()["rules"]


@app.post("/api/rules")
def create_rule(rule: RuleIn, user=Depends(require_role("operator")),
                 db: Session = Depends(get_session)):
    data = _load_rules()
    if any(r["id"] == rule.id for r in data["rules"]):
        raise HTTPException(status_code=400, detail="Rule ID already exists")
    data["rules"].append(rule.dict(exclude_none=True))
    _save_rules(data)
    db.add(RuleAuditLog(username=user["username"], action="create",
                         rule_id=rule.id, diff=json.dumps(rule.dict())))
    db.commit()
    return {"status": "created", "rule": rule}


@app.put("/api/rules/{rule_id}")
def update_rule(rule_id: int, rule: RuleIn, user=Depends(require_role("operator")),
                 db: Session = Depends(get_session)):
    data = _load_rules()
    for i, r in enumerate(data["rules"]):
        if r["id"] == rule_id:
            old = data["rules"][i]
            data["rules"][i] = rule.dict(exclude_none=True)
            _save_rules(data)
            db.add(RuleAuditLog(username=user["username"], action="update", rule_id=rule_id,
                                 diff=json.dumps({"old": old, "new": rule.dict()})))
            db.commit()
            return {"status": "updated", "rule": rule}
    raise HTTPException(status_code=404, detail="Rule not found")


@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: int, user=Depends(require_role("admin")),
                 db: Session = Depends(get_session)):
    data = _load_rules()
    before = len(data["rules"])
    data["rules"] = [r for r in data["rules"] if r["id"] != rule_id]
    if len(data["rules"]) == before:
        raise HTTPException(status_code=404, detail="Rule not found")
    _save_rules(data)
    db.add(RuleAuditLog(username=user["username"], action="delete", rule_id=rule_id, diff=None))
    db.commit()
    return {"status": "deleted"}


@app.post("/api/rules/{rule_id}/toggle")
def toggle_rule(rule_id: int, user=Depends(require_role("operator")),
                 db: Session = Depends(get_session)):
    data = _load_rules()
    for r in data["rules"]:
        if r["id"] == rule_id:
            r["enabled"] = not r.get("enabled", True)
            _save_rules(data)
            db.add(RuleAuditLog(username=user["username"],
                                 action="enable" if r["enabled"] else "disable",
                                 rule_id=rule_id, diff=None))
            db.commit()
            return {"status": "toggled", "enabled": r["enabled"]}
    raise HTTPException(status_code=404, detail="Rule not found")


# ---------------------------------------------------------------- Logs & Events

@app.get("/api/logs/traffic")
def get_traffic_logs(limit: int = 100, action: str | None = None,
                      user=Depends(get_current_user), db: Session = Depends(get_session)):
    q = db.query(TrafficLog).order_by(desc(TrafficLog.timestamp))
    if action:
        q = q.filter(TrafficLog.action == action)
    rows = q.limit(min(limit, 1000)).all()
    return [
        {"id": r.id, "timestamp": r.timestamp.isoformat(), "src_ip": r.src_ip,
         "dst_ip": r.dst_ip, "src_port": r.src_port, "dst_port": r.dst_port,
         "protocol": r.protocol, "action": r.action, "rule_name": r.matched_rule_name,
         "direction": r.direction}
        for r in rows
    ]


@app.get("/api/logs/events")
def get_security_events(limit: int = 100, user=Depends(get_current_user),
                         db: Session = Depends(get_session)):
    rows = db.query(SecurityEvent).order_by(desc(SecurityEvent.timestamp)).limit(min(limit, 1000)).all()
    return [
        {"id": r.id, "timestamp": r.timestamp.isoformat(), "event_type": r.event_type,
         "src_ip": r.src_ip, "severity": r.severity, "description": r.description,
         "auto_blocked": r.auto_blocked}
        for r in rows
    ]


# ---------------------------------------------------------------- Blocked IPs

@app.get("/api/blocked-ips")
def list_blocked_ips(user=Depends(get_current_user), db: Session = Depends(get_session)):
    rows = db.query(BlockedIP).order_by(desc(BlockedIP.blocked_at)).all()
    return [
        {"id": r.id, "ip_address": r.ip_address, "reason": r.reason,
         "blocked_at": r.blocked_at.isoformat(),
         "expires_at": r.expires_at.isoformat() if r.expires_at else None,
         "auto": r.auto}
        for r in rows
    ]


@app.post("/api/blocked-ips")
def block_ip(req: BlockIPRequest, user=Depends(require_role("operator")),
             db: Session = Depends(get_session)):
    existing = db.query(BlockedIP).filter_by(ip_address=req.ip_address).first()
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=req.duration_seconds)
                  if req.duration_seconds else None)
    if existing:
        existing.reason, existing.expires_at = req.reason, expires_at
    else:
        db.add(BlockedIP(ip_address=req.ip_address, reason=req.reason,
                          expires_at=expires_at, auto=False))
    db.commit()
    return {"status": "blocked", "ip_address": req.ip_address}


@app.delete("/api/blocked-ips/{ip_address}")
def unblock_ip(ip_address: str, user=Depends(require_role("operator")),
               db: Session = Depends(get_session)):
    deleted = db.query(BlockedIP).filter_by(ip_address=ip_address).delete()
    db.commit()
    if not deleted:
        raise HTTPException(status_code=404, detail="IP not in block list")
    return {"status": "unblocked", "ip_address": ip_address}


# ---------------------------------------------------------------- Stats

@app.get("/api/stats/summary")
def stats_summary(user=Depends(get_current_user), db: Session = Depends(get_session)):
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    total = db.query(func.count(TrafficLog.id)).filter(TrafficLog.timestamp >= since).scalar()
    allowed = db.query(func.count(TrafficLog.id)).filter(
        TrafficLog.timestamp >= since, TrafficLog.action == "allow").scalar()
    denied = db.query(func.count(TrafficLog.id)).filter(
        TrafficLog.timestamp >= since, TrafficLog.action == "deny").scalar()
    events_24h = db.query(func.count(SecurityEvent.id)).filter(
        SecurityEvent.timestamp >= since).scalar()
    active_blocks = db.query(func.count(BlockedIP.id)).scalar()

    top_talkers = (
        db.query(TrafficLog.src_ip, func.count(TrafficLog.id).label("cnt"))
        .filter(TrafficLog.timestamp >= since)
        .group_by(TrafficLog.src_ip)
        .order_by(desc("cnt")).limit(5).all()
    )
    top_blocked = (
        db.query(TrafficLog.src_ip, func.count(TrafficLog.id).label("cnt"))
        .filter(TrafficLog.timestamp >= since, TrafficLog.action == "deny")
        .group_by(TrafficLog.src_ip)
        .order_by(desc("cnt")).limit(5).all()
    )

    return {
        "window": "24h",
        "total_packets": total or 0,
        "allowed": allowed or 0,
        "denied": denied or 0,
        "security_events": events_24h or 0,
        "active_blocks": active_blocks or 0,
        "top_talkers": [{"ip": ip, "count": cnt} for ip, cnt in top_talkers],
        "top_blocked": [{"ip": ip, "count": cnt} for ip, cnt in top_blocked],
    }


# ---------------------------------------------------------------- WebSocket live feed

class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


@app.websocket("/ws/live")
async def websocket_live_feed(ws: WebSocket):
    """
    Streams the most recent traffic log row every second.
    In a full deployment, the packet engine would push events directly
    via a message queue (Redis pub/sub) instead of polling the DB.
    """
    await manager.connect(ws)
    db = SessionLocal()
    last_id = 0
    try:
        row = db.query(func.max(TrafficLog.id)).scalar()
        last_id = row or 0
        while True:
            new_rows = (
                db.query(TrafficLog)
                .filter(TrafficLog.id > last_id)
                .order_by(TrafficLog.id.asc())
                .limit(50)
                .all()
            )
            for r in new_rows:
                last_id = r.id
                await ws.send_json({
                    "type": "traffic",
                    "id": r.id, "timestamp": r.timestamp.isoformat(),
                    "src_ip": r.src_ip, "dst_ip": r.dst_ip,
                    "dst_port": r.dst_port, "protocol": r.protocol,
                    "action": r.action, "rule_name": r.matched_rule_name,
                })
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        manager.disconnect(ws)
    finally:
        db.close()


# ---------------------------------------------------------------- Dashboard static files

dashboard_dir = os.path.join(BASE_DIR, "dashboard")
if os.path.isdir(dashboard_dir):
    app.mount("/static", StaticFiles(directory=dashboard_dir), name="static")

    @app.get("/")
    def serve_dashboard():
        return FileResponse(os.path.join(dashboard_dir, "index.html"))


if __name__ == "__main__":
    import uvicorn
    with open(os.path.join(BASE_DIR, "config", "settings.yaml")) as f:
        settings = yaml.safe_load(f)
    uvicorn.run(app, host=settings["api"]["host"], port=settings["api"]["port"])
