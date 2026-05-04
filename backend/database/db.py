# ─────────────────────────────────────────────
#  SLAID — Database Connection (PostgreSQL/SQLite + SQLAlchemy)
# ─────────────────────────────────────────────

from sqlalchemy import create_engine, event, inspect, text, or_
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from config import DATABASE_URL
from utils.security import hash_password

# SQLite: check_same_thread=False is needed for FastAPI's threaded requests
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {},
    echo=False,
    pool_pre_ping=True,
)

if engine.dialect.name == "postgresql":
    @event.listens_for(engine, "connect")
    def _set_postgres_timezone(dbapi_connection, _connection_record):
        with dbapi_connection.cursor() as cursor:
            cursor.execute("SET TIME ZONE 'UTC'")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def init_db():
    """Create all tables if they don't exist."""
    from database import models  # noqa: F401 — import to register models
    Base.metadata.create_all(bind=engine)
    _ensure_schema_updates()
    _ensure_default_users()


def _datetime_sql_type() -> str:
    return "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"


def _ensure_schema_updates():
    inspector = inspect(engine)
    if "logs" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("logs")}
    datetime_sql = _datetime_sql_type()
    boolean_true = "TRUE" if engine.dialect.name == "postgresql" else "1"
    required_columns = {
        "review_status": "ALTER TABLE logs ADD COLUMN review_status VARCHAR NOT NULL DEFAULT 'new'",
        "feedback_label": "ALTER TABLE logs ADD COLUMN feedback_label VARCHAR",
        "reviewer_note": "ALTER TABLE logs ADD COLUMN reviewer_note TEXT",
        "reviewed_at": f"ALTER TABLE logs ADD COLUMN reviewed_at {datetime_sql}",
        "source_timestamp": "ALTER TABLE logs ADD COLUMN source_timestamp VARCHAR",
        "agent_name": "ALTER TABLE logs ADD COLUMN agent_name VARCHAR",
        "campus_id": "ALTER TABLE logs ADD COLUMN campus_id VARCHAR",
        "site_id": "ALTER TABLE logs ADD COLUMN site_id VARCHAR",
        "host_id": "ALTER TABLE logs ADD COLUMN host_id VARCHAR",
        "collector_id": "ALTER TABLE logs ADD COLUMN collector_id VARCHAR",
        "os_type": "ALTER TABLE logs ADD COLUMN os_type VARCHAR",
        "sequence": "ALTER TABLE logs ADD COLUMN sequence INTEGER",
        "checkpoint": "ALTER TABLE logs ADD COLUMN checkpoint VARCHAR",
        "archive_id": "ALTER TABLE logs ADD COLUMN archive_id VARCHAR",
    }

    with engine.begin() as connection:
        for column_name, statement in required_columns.items():
            if column_name not in existing_columns:
                connection.execute(text(statement))

    if "raw_logs" in inspector.get_table_names():
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    UPDATE logs
                    SET agent_name = (
                        SELECT raw_logs.agent_name
                        FROM raw_logs
                        WHERE raw_logs.id = logs.raw_id
                    )
                    WHERE agent_name IS NULL AND raw_id IS NOT NULL
                    """
                )
            )

    if "raw_logs" in inspector.get_table_names():
        existing_columns = {column["name"] for column in inspector.get_columns("raw_logs")}
        raw_log_columns = {
            "source_timestamp": "ALTER TABLE raw_logs ADD COLUMN source_timestamp VARCHAR",
            "campus_id": "ALTER TABLE raw_logs ADD COLUMN campus_id VARCHAR",
            "site_id": "ALTER TABLE raw_logs ADD COLUMN site_id VARCHAR",
            "host_id": "ALTER TABLE raw_logs ADD COLUMN host_id VARCHAR",
            "collector_id": "ALTER TABLE raw_logs ADD COLUMN collector_id VARCHAR",
            "os_type": "ALTER TABLE raw_logs ADD COLUMN os_type VARCHAR",
            "sequence": "ALTER TABLE raw_logs ADD COLUMN sequence INTEGER",
            "checkpoint": "ALTER TABLE raw_logs ADD COLUMN checkpoint VARCHAR",
            "archive_id": "ALTER TABLE raw_logs ADD COLUMN archive_id VARCHAR",
        }
        with engine.begin() as connection:
            for column_name, statement in raw_log_columns.items():
                if column_name not in existing_columns:
                    connection.execute(text(statement))

    if "audit_events" in inspector.get_table_names():
        existing_columns = {column["name"] for column in inspector.get_columns("audit_events")}
        audit_columns = {
            "label": "ALTER TABLE audit_events ADD COLUMN label VARCHAR NOT NULL DEFAULT 'normal'",
        }
        with engine.begin() as connection:
            for column_name, statement in audit_columns.items():
                if column_name not in existing_columns:
                    connection.execute(text(statement))

    if "blocked_ips" in inspector.get_table_names():
        existing_columns = {column["name"] for column in inspector.get_columns("blocked_ips")}
        datetime_sql = _datetime_sql_type()
        blocked_ip_columns = {
            "agent_name": "ALTER TABLE blocked_ips ADD COLUMN agent_name VARCHAR",
            "host": "ALTER TABLE blocked_ips ADD COLUMN host VARCHAR",
            "source": "ALTER TABLE blocked_ips ADD COLUMN source VARCHAR NOT NULL DEFAULT 'dashboard'",
            "block_type": "ALTER TABLE blocked_ips ADD COLUMN block_type VARCHAR NOT NULL DEFAULT 'manual'",
            "created_by": "ALTER TABLE blocked_ips ADD COLUMN created_by VARCHAR",
            "expires_at": f"ALTER TABLE blocked_ips ADD COLUMN expires_at {datetime_sql}",
            "released_at": f"ALTER TABLE blocked_ips ADD COLUMN released_at {datetime_sql}",
            "release_reason": "ALTER TABLE blocked_ips ADD COLUMN release_reason TEXT",
            "details": "ALTER TABLE blocked_ips ADD COLUMN details TEXT",
        }
        with engine.begin() as connection:
            for column_name, statement in blocked_ip_columns.items():
                if column_name not in existing_columns:
                    connection.execute(text(statement))

    if "commands" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("commands")}
    datetime_sql = _datetime_sql_type()
    required_columns = {
        "created_by": "ALTER TABLE commands ADD COLUMN created_by VARCHAR NOT NULL DEFAULT 'system'",
        "reason": "ALTER TABLE commands ADD COLUMN reason TEXT",
        "source": "ALTER TABLE commands ADD COLUMN source VARCHAR NOT NULL DEFAULT 'dashboard'",
        "correlation_id": "ALTER TABLE commands ADD COLUMN correlation_id VARCHAR NOT NULL DEFAULT ''",
        "lock_token": "ALTER TABLE commands ADD COLUMN lock_token VARCHAR",
        "locked_at": f"ALTER TABLE commands ADD COLUMN locked_at {datetime_sql}",
    }

    with engine.begin() as connection:
        for column_name, statement in required_columns.items():
            if column_name not in existing_columns:
                connection.execute(text(statement))

    if "agents" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("agents")}
    datetime_sql = _datetime_sql_type()
    agent_columns = {
        "last_heartbeat": f"ALTER TABLE agents ADD COLUMN last_heartbeat {datetime_sql}",
        "heartbeat_count": "ALTER TABLE agents ADD COLUMN heartbeat_count INTEGER NOT NULL DEFAULT 0",
        "revoked_at": f"ALTER TABLE agents ADD COLUMN revoked_at {datetime_sql}",
        "secret_rotated_at": f"ALTER TABLE agents ADD COLUMN secret_rotated_at {datetime_sql}",
        "started_at": f"ALTER TABLE agents ADD COLUMN started_at {datetime_sql}",
        "last_ingest": f"ALTER TABLE agents ADD COLUMN last_ingest {datetime_sql}",
        "last_command_poll": f"ALTER TABLE agents ADD COLUMN last_command_poll {datetime_sql}",
        "campus_id": "ALTER TABLE agents ADD COLUMN campus_id VARCHAR",
        "site_id": "ALTER TABLE agents ADD COLUMN site_id VARCHAR",
        "host_id": "ALTER TABLE agents ADD COLUMN host_id VARCHAR",
        "host_group_id": "ALTER TABLE agents ADD COLUMN host_group_id VARCHAR",
        "collector_id": "ALTER TABLE agents ADD COLUMN collector_id VARCHAR",
        "os_type": "ALTER TABLE agents ADD COLUMN os_type VARCHAR",
        "agent_version": "ALTER TABLE agents ADD COLUMN agent_version VARCHAR",
        "enrollment_state": "ALTER TABLE agents ADD COLUMN enrollment_state VARCHAR",
        "source_health": "ALTER TABLE agents ADD COLUMN source_health TEXT",
        "last_checkpoint": "ALTER TABLE agents ADD COLUMN last_checkpoint TEXT",
        "capabilities": "ALTER TABLE agents ADD COLUMN capabilities TEXT",
        "detect_only": f"ALTER TABLE agents ADD COLUMN detect_only BOOLEAN NOT NULL DEFAULT {boolean_true}",
    }
    with engine.begin() as connection:
        for column_name, statement in agent_columns.items():
            if column_name not in existing_columns:
                connection.execute(text(statement))
        connection.execute(
            text(
                """
                UPDATE agents
                SET started_at = COALESCE(started_at, last_seen)
                WHERE started_at IS NULL
                """
            )
        )

    if "users" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("users")}
    datetime_sql = _datetime_sql_type()
    user_columns = {
        "session_token": "ALTER TABLE users ADD COLUMN session_token VARCHAR",
        "token_last_used": f"ALTER TABLE users ADD COLUMN token_last_used {datetime_sql}",
        "password_salt": "ALTER TABLE users ADD COLUMN password_salt VARCHAR",
        "password_hash": "ALTER TABLE users ADD COLUMN password_hash VARCHAR",
        "last_login_at": f"ALTER TABLE users ADD COLUMN last_login_at {datetime_sql}",
        "campus_scope": "ALTER TABLE users ADD COLUMN campus_scope VARCHAR",
        "site_scope": "ALTER TABLE users ADD COLUMN site_scope VARCHAR",
        "auth_source": "ALTER TABLE users ADD COLUMN auth_source VARCHAR",
    }
    with engine.begin() as connection:
        for column_name, statement in user_columns.items():
            if column_name not in existing_columns:
                connection.execute(text(statement))


def _ensure_default_users():
    from config import (
        DEFAULT_ADMIN_EMAIL,
        DEFAULT_ADMIN_PASSWORD,
        DEFAULT_ADMIN_USERNAME,
        DEFAULT_SECURITY_EMAIL,
        DEFAULT_SECURITY_PASSWORD,
        DEFAULT_SECURITY_USERNAME,
    )
    from database.models import User

    templates = [
        {
            "username": DEFAULT_ADMIN_USERNAME,
            "email": DEFAULT_ADMIN_EMAIL,
            "role": "admin",
            "password": DEFAULT_ADMIN_PASSWORD,
        },
        {
            "username": DEFAULT_SECURITY_USERNAME,
            "email": DEFAULT_SECURITY_EMAIL,
            "role": "security",
            "password": DEFAULT_SECURITY_PASSWORD,
        },
    ]

    session = SessionLocal()
    try:
        for template in templates:
            exists = (
                session.query(User)
                .filter(
                    or_(User.username == template["username"], User.email == template["email"])
                )
                .first()
            )
            if exists:
                salt, password_hash = hash_password(template["password"])
                exists.username = template["username"]
                exists.email = template["email"]
                exists.role = template["role"]
                exists.password_salt = salt
                exists.password_hash = password_hash
                continue
            salt, password_hash = hash_password(template["password"])
            session.add(
                User(
                    username=template["username"],
                    email=template["email"],
                    role=template["role"],
                    password_salt=salt,
                    password_hash=password_hash,
                )
            )
        session.commit()
    finally:
        session.close()


def get_db():
    """FastAPI dependency — yields a DB session and closes it after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
