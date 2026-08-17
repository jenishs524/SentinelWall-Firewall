import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient

from api.main import app
from db.database import SessionLocal, init_db
from api.auth import hash_password
from db.models import User


def setup_module(module):
    init_db()
    db = SessionLocal()
    try:
        # Create an admin user for testing
        if not db.query(User).filter_by(username="testadmin").first():
            db.add(User(username="testadmin", password_hash=hash_password("secretpw"), role="admin"))
            db.commit()
    finally:
        db.close()


def get_token(client: TestClient):
    r = client.post("/api/auth/login", json={"username": "testadmin", "password": "secretpw"})
    assert r.status_code == 200
    return r.json()["access_token"]


def test_admin_user_crud():
    client = TestClient(app)
    token = get_token(client)
    headers = {"Authorization": f"Bearer {token}"}

    # create user
    r = client.post("/api/admin/users", headers=headers, json={"username": "alice", "password": "pw", "role": "viewer"})
    assert r.status_code == 200
    uid = r.json()["user"]["id"]

    # list users
    r = client.get("/api/admin/users", headers=headers)
    assert r.status_code == 200
    names = [u["username"] for u in r.json()]
    assert "alice" in names

    # update role
    r = client.put(f"/api/admin/users/{uid}/role", headers=headers, json={"role": "operator"})
    assert r.status_code == 200
    assert r.json()["user"]["role"] == "operator"

    # delete
    r = client.delete(f"/api/admin/users/{uid}", headers=headers)
    assert r.status_code == 200
