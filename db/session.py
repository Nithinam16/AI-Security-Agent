"""DB session factory — SQLite (dev) or PostgreSQL (prod) via DATABASE_URL."""
from __future__ import annotations
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from dotenv import load_dotenv
from db.models import Base

load_dotenv()

_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./ai_agent.db")

# connect_args only needed for SQLite
_connect_args = {"check_same_thread": False} if "sqlite" in _DATABASE_URL else {}

engine = create_engine(_DATABASE_URL, connect_args=_connect_args, echo=False)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


def init_db() -> None:
    """Create all tables if they don't exist."""
    Base.metadata.create_all(bind=engine)


def get_session() -> Session:
    """Return a new SQLAlchemy session. Caller must close()."""
    return SessionLocal()
