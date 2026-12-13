"""SQLAlchemy database engine, session factory, and initialization helpers."""

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Base declarative class for all BatchGuard AI ORM models."""


def _build_engine():
    settings = get_settings()
    connect_args = (
        {"check_same_thread": False}
        if settings.database_url.startswith("sqlite")
        else {}
    )
    return create_engine(
        settings.database_url,
        connect_args=connect_args,
        future=True,
    )


engine = _build_engine()
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    class_=Session,
)


def init_db() -> None:
    """Create database tables if they do not exist and apply safe SQLite column migrations."""
    from app.database import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    # Ensure backward-compatible schema migration for existing SQLite databases
    if engine.url.get_backend_name() == "sqlite":
        with engine.begin() as conn:
            cols = {
                row[1]
                for row in conn.execute(text("PRAGMA table_info(analysis_records)")).fetchall()
            }
            if cols and "raw_content" not in cols:
                conn.execute(text("ALTER TABLE analysis_records ADD COLUMN raw_content TEXT"))


def check_db_connection() -> bool:
    """Verify live database connectivity with a lightweight query."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
