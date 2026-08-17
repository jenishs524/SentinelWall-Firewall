"""
SentinelWall - Database session management
"""
import os
import yaml
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from db.models import Base

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _load_settings():
    with open(os.path.join(_BASE_DIR, "config", "settings.yaml")) as f:
        return yaml.safe_load(f)

_settings = _load_settings()
_db_path = os.path.join(_BASE_DIR, _settings["logging"]["db_path"])
os.makedirs(os.path.dirname(_db_path), exist_ok=True)

engine = create_engine(f"sqlite:///{_db_path}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db():
    Base.metadata.create_all(bind=engine)


def get_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
