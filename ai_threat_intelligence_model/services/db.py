from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

_DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "threats.db"


_DEV_ADMIN_PASSWORD_HASH = (
    "$2b$12$5jBvdu7iqYy3E3TeYhdCFO551v96T/EwHXFgrT9DV2mEpkVgGOn0e"
)
_DEV_ANALYST_PASSWORD_HASH = (
    "$2b$12$WuQKPz3QSQj2XoiUWKn9Ju0JR4W0E.ECaamotyw9jpnfD48Ex5NqW"
)

_VALID_STATUSES = {
    "New",
    "In Review",
    "Investigating",
    "Resolved",
    "False Positive",
    "Closed",
    "Escalated",
}


PERSISTED_FIELDS = (
    "id",
    "created_at",
    "source",
    "indicator",
    "indicator_type",
    "verdict",
    "attack_type",
    "ml_probability",
    "confidence_level",
    "risk_score",
    "risk_level",
    "severity",
    "recommended_action",
    "recommended_fix",
    "explanation",
    "otx_reputation",
    "otx_pulse_count",
    "otx_tags",
    "routing_model",
    "routing_confidence",
    "evidence_basis",
    "raw_input",
    "full_result",
    "threat_intel",
    "status",
    "assigned_to",
    "email_sent",
)


def _utcnow_iso() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _to_float(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _to_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def _normalize_payload(threat: Mapping[str, Any]) -> Dict[str, Any]:
    row: Dict[str, Any] = {}
    row["id"] = str(threat.get("id") or uuid.uuid4().hex)
    row["created_at"] = str(threat.get("created_at") or _utcnow_iso())
    row["source"] = threat.get("source")
    row["indicator"] = threat.get("indicator")
    row["indicator_type"] = threat.get("indicator_type")
    row["verdict"] = threat.get("verdict") or "UNKNOWN"
    row["attack_type"] = threat.get("attack_type")
    row["ml_probability"] = _to_float(threat.get("ml_probability"))
    row["confidence_level"] = threat.get("confidence_level")
    row["risk_score"] = _to_int(threat.get("risk_score"))
    row["risk_level"] = threat.get("risk_level") or "UNKNOWN"
    row["severity"] = threat.get("severity")
    row["recommended_action"] = threat.get("recommended_action")
    row["recommended_fix"] = threat.get("recommended_fix")
    row["explanation"] = threat.get("explanation")
    row["otx_reputation"] = threat.get("otx_reputation")
    row["otx_pulse_count"] = _to_int(threat.get("otx_pulse_count"))
    tags = threat.get("otx_tags")
    row["otx_tags"] = list(tags) if isinstance(tags, (list, tuple)) else []
    row["routing_model"] = threat.get("routing_model")
    row["routing_confidence"] = _to_float(threat.get("routing_confidence"))
    row["evidence_basis"] = threat.get("evidence_basis")
    row["raw_input"] = threat.get("raw_input") or {}
    row["full_result"] = threat.get("full_result") or {}
    ti = threat.get("threat_intel")
    row["threat_intel"] = dict(ti) if isinstance(ti, Mapping) else {}
    status = str(threat.get("status") or "New").strip()
    row["status"] = status if status in _VALID_STATUSES else "New"
    row["assigned_to"] = threat.get("assigned_to")
    row["email_sent"] = _to_bool(threat.get("email_sent"))
    return row


class ThreatDB(ABC):

    backend: str = "abstract"

    @abstractmethod
    def save_threat(self, threat: Mapping[str, Any]) -> str: ...

    @abstractmethod
    def get_all_threats(
        self,
        limit: int = 200,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def get_threat_by_id(self, threat_id: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def update_threat(
        self, threat_id: str, patch: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def mark_email_sent(self, threat_id: str, sent: bool = True) -> None: ...

    @abstractmethod
    def get_stats(self) -> Dict[str, Any]: ...

    @abstractmethod
    def list_users(self, active_only: bool = True) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def list_analysts(self) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def create_user(
        self,
        email: str,
        display_name: str,
        role: str,
        password: Optional[str] = None,
    ) -> Dict[str, Any]: ...

    @abstractmethod
    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def fetch_user_credentials_by_email(
        self, email: str
    ) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def fetch_user_credentials_by_id(
        self, user_id: str
    ) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def update_user(
        self, user_id: str, fields: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def update_user_password(self, user_id: str, new_password: str) -> None: ...

    @abstractmethod
    def deactivate_user(self, user_id: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def count_active_admins(self) -> int: ...

    @abstractmethod
    def create_case_event(
        self,
        threat_id: str,
        event_type: str,
        title: str,
        description: Optional[str] = None,
        actor: Optional[Mapping[str, Any]] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]: ...

    @abstractmethod
    def list_case_events(self, threat_id: str) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def add_case_note(
        self,
        threat_id: str,
        note_text: str,
        actor: Mapping[str, Any],
    ) -> Dict[str, Any]: ...

    @abstractmethod
    def assign_threat(
        self,
        threat_id: str,
        assignee_user_id: Optional[str],
        assigned_by_user_id: Optional[str],
    ) -> Optional[Dict[str, Any]]: ...

    def get_status(self) -> Dict[str, Any]:
        return {"backend": self.backend, "ok": True, "error": None}


def _normalize_role(role: str) -> str:
    r = str(role or "").strip().lower()
    if r not in {"admin", "analyst"}:
        raise ValueError("role must be admin or analyst")
    return r


def _validate_new_plain_password(password: str) -> str:
    p = (password or "").strip()
    if len(p) < 8:
        raise ValueError("password must be at least 8 characters")
    return p


def _serialize_user_out(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(row.get("id")),
        "email": row.get("email"),
        "display_name": row.get("display_name"),
        "role": row.get("role"),
        "is_active": bool(row.get("is_active", True)),
    }


_CASE_EVENT_TYPES = frozenset(
    {
        "case_created",
        "status_changed",
        "assigned",
        "unassigned",
        "analyst_note_added",
        "recommended_fix_generated",
        "explanation_generated",
        "email_notification_sent",
        "email_notification_failed",
        "threat_intel_enrichment",
    }
)


def _serialize_case_event_out(row: Mapping[str, Any]) -> Dict[str, Any]:
    meta = row.get("metadata")
    if isinstance(meta, str):
        try:
            meta = json.loads(meta) if meta.strip() else {}
        except json.JSONDecodeError:
            meta = {}
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        meta = {}
    return {
        "id": str(row.get("id")),
        "threat_id": str(row.get("threat_id")),
        "event_type": row.get("event_type"),
        "title": row.get("title"),
        "description": row.get("description"),
        "actor_email": row.get("actor_email"),
        "actor_name": row.get("actor_name"),
        "actor_role": row.get("actor_role"),
        "old_value": row.get("old_value"),
        "new_value": row.get("new_value"),
        "metadata": meta,
        "created_at": row.get("created_at"),
    }


def _sqlite_ensure_column(
    conn: sqlite3.Connection, table: str, column: str, decl: str
) -> None:
    cur = conn.execute(f"PRAGMA table_info({table})")
    existing = {str(r[1]) for r in cur.fetchall()}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {decl}")


class SqliteThreatDB(ThreatDB):

    backend = "sqlite"

    def __init__(self, db_path: Optional[os.PathLike] = None) -> None:
        self.db_path = Path(db_path) if db_path else _DEFAULT_DB_PATH
        self._write_lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threats_v2 (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    source TEXT,
                    indicator TEXT,
                    indicator_type TEXT,
                    verdict TEXT,
                    attack_type TEXT,
                    ml_probability REAL,
                    confidence_level TEXT,
                    risk_score INTEGER,
                    risk_level TEXT,
                    severity TEXT,
                    recommended_action TEXT,
                    recommended_fix TEXT,
                    explanation TEXT,
                    otx_reputation TEXT,
                    otx_pulse_count INTEGER,
                    otx_tags TEXT,
                    routing_model TEXT,
                    routing_confidence REAL,
                    evidence_basis TEXT,
                    raw_input TEXT,
                    full_result TEXT,
                    status TEXT DEFAULT 'New',
                    assigned_to TEXT,
                    email_sent INTEGER DEFAULT 0
                )
                """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_threats_v2_created_at "
                "ON threats_v2(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_threats_v2_status "
                "ON threats_v2(status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_threats_v2_severity "
                "ON threats_v2(severity)"
            )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS app_users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_app_users_email ON app_users(email)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_app_users_role ON app_users(role)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_app_users_active ON app_users(is_active)"
            )
            _sqlite_ensure_column(
                conn,
                "app_users",
                "password_hash",
                "password_hash TEXT NOT NULL DEFAULT ''",
            )
            for col, decl in (
                ("assigned_to_user_id", "assigned_to_user_id TEXT"),
                ("assigned_to_email", "assigned_to_email TEXT"),
                ("assigned_to_name", "assigned_to_name TEXT"),
                ("assigned_by", "assigned_by TEXT"),
                ("assigned_at", "assigned_at TEXT"),
                ("threat_intel", "threat_intel TEXT NOT NULL DEFAULT '{}'"),
            ):
                _sqlite_ensure_column(conn, "threats_v2", col, decl)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS case_events (
                    id TEXT PRIMARY KEY,
                    threat_id TEXT NOT NULL,
                    actor_user_id TEXT,
                    actor_email TEXT,
                    actor_name TEXT,
                    actor_role TEXT,
                    event_type TEXT NOT NULL,
                    old_value TEXT,
                    new_value TEXT,
                    title TEXT NOT NULL,
                    description TEXT,
                    metadata TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                )
                """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_case_events_threat_id "
                "ON case_events(threat_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_case_events_event_type "
                "ON case_events(event_type)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_case_events_created_at "
                "ON case_events(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_case_events_actor_email "
                "ON case_events(actor_email)"
            )
            empty_users = int(
                conn.execute("SELECT COUNT(*) FROM app_users").fetchone()[0]
            )
            if empty_users == 0:
                now = _utcnow_iso()
                seed = (
                    (
                        str(uuid.uuid4()),
                        "ammar.fb23@gmail.com",
                        "Ammar Fahad",
                        "admin",
                        1,
                        now,
                        now,
                        _DEV_ADMIN_PASSWORD_HASH,
                    ),
                    (
                        str(uuid.uuid4()),
                        "3boomer23@gmail.com",
                        "PLACEHOLDER_NAME",
                        "analyst",
                        1,
                        now,
                        now,
                        _DEV_ANALYST_PASSWORD_HASH,
                    ),
                )
                conn.executemany(
                    """
                    INSERT INTO app_users (
                        id, email, display_name, role, is_active,
                        created_at, updated_at, password_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    seed,
                )
            conn.execute(
                """
                UPDATE app_users SET password_hash = ?
                WHERE lower(email) = ? AND (password_hash IS NULL OR password_hash = '')
                """,
                (_DEV_ADMIN_PASSWORD_HASH, "ammar.fb23@gmail.com"),
            )
            conn.execute(
                """
                UPDATE app_users SET password_hash = ?
                WHERE lower(email) = ? AND (password_hash IS NULL OR password_hash = '')
                """,
                (_DEV_ANALYST_PASSWORD_HASH, "3boomer23@gmail.com"),
            )
            conn.commit()

    def save_threat(self, threat: Mapping[str, Any]) -> str:
        row = _normalize_payload(threat)
        with self._write_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO threats_v2 (
                    id, created_at, source, indicator, indicator_type,
                    verdict, attack_type, ml_probability, confidence_level,
                    risk_score, risk_level, severity,
                    recommended_action, recommended_fix, explanation,
                    otx_reputation, otx_pulse_count, otx_tags,
                    routing_model, routing_confidence, evidence_basis,
                    raw_input, full_result, threat_intel, status, assigned_to, email_sent,
                    assigned_to_user_id, assigned_to_email, assigned_to_name,
                    assigned_by, assigned_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["created_at"],
                    row["source"],
                    row["indicator"],
                    row["indicator_type"],
                    row["verdict"],
                    row["attack_type"],
                    row["ml_probability"],
                    row["confidence_level"],
                    row["risk_score"],
                    row["risk_level"],
                    row["severity"],
                    row["recommended_action"],
                    row["recommended_fix"],
                    row["explanation"],
                    row["otx_reputation"],
                    row["otx_pulse_count"],
                    json.dumps(row["otx_tags"]),
                    row["routing_model"],
                    row["routing_confidence"],
                    row["evidence_basis"],
                    json.dumps(row["raw_input"]),
                    json.dumps(row["full_result"]),
                    json.dumps(row["threat_intel"]),
                    row["status"],
                    row["assigned_to"],
                    1 if row["email_sent"] else 0,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
            )
            conn.commit()
        return row["id"]

    def mark_email_sent(self, threat_id: str, sent: bool = True) -> None:
        with self._write_lock, self._connect() as conn:
            conn.execute(
                "UPDATE threats_v2 SET email_sent = ? WHERE id = ?",
                (1 if sent else 0, str(threat_id)),
            )
            conn.commit()

    def update_threat(
        self, threat_id: str, patch: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]:
        allowed = {"status", "assigned_to", "email_sent"}
        clean: Dict[str, Any] = {}
        for key, val in patch.items():
            if key not in allowed:
                continue
            if key == "status":
                val = str(val or "").strip()
                if val not in _VALID_STATUSES:
                    continue
            if key == "email_sent":
                val = 1 if _to_bool(val) else 0
            clean[key] = val
        if not clean:
            return self.get_threat_by_id(threat_id)
        cols = ", ".join(f"{k} = ?" for k in clean)
        params = list(clean.values()) + [str(threat_id)]
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(f"UPDATE threats_v2 SET {cols} WHERE id = ?", params)
            conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_threat_by_id(threat_id)

    def get_all_threats(
        self,
        limit: int = 200,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 200), 1000))
        offset = max(0, int(offset or 0))
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM threats_v2 WHERE status = ? "
                    "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                    (status, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM threats_v2 "
                    "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        return [_sqlite_row_to_dict(r) for r in rows]

    def get_threat_by_id(self, threat_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM threats_v2 WHERE id = ?", (str(threat_id),)
            ).fetchone()
        return _sqlite_row_to_dict(row) if row else None

    def get_stats(self) -> Dict[str, Any]:
        with self._connect() as conn:
            agg = conn.execute("""
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN status IN (
                        'New', 'In Review', 'Investigating', 'Escalated'
                    ) THEN 1 ELSE 0 END), 0) AS open_cases,
                    COALESCE(SUM(CASE WHEN UPPER(severity) = 'CRITICAL'
                        OR UPPER(risk_level) = 'CRITICAL' THEN 1 ELSE 0 END), 0
                    ) AS critical_count,
                    COALESCE(SUM(CASE WHEN (
                        assigned_to_user_id IS NULL OR assigned_to_user_id = ''
                    ) AND (
                        assigned_to_email IS NULL OR assigned_to_email = ''
                    ) AND status NOT IN (
                        'Closed', 'Resolved', 'False Positive'
                    ) THEN 1 ELSE 0 END), 0) AS unassigned_count,
                    COALESCE(SUM(CASE WHEN UPPER(verdict) = 'MALICIOUS'
                        THEN 1 ELSE 0 END), 0) AS malicious_count,
                    COALESCE(SUM(CASE WHEN UPPER(verdict) IN (
                        'BENIGN', 'LIKELY BENIGN', 'LIKELY_BENIGN'
                    ) THEN 1 ELSE 0 END), 0) AS benign_count,
                    COALESCE(SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END), 0
                    ) AS new_count,
                    COALESCE(SUM(CASE WHEN status IN (
                        'Investigating', 'In Review'
                    ) THEN 1 ELSE 0 END), 0) AS investigating_count,
                    COALESCE(SUM(CASE WHEN status = 'Escalated'
                        THEN 1 ELSE 0 END), 0) AS escalated_count,
                    COALESCE(SUM(CASE WHEN status = 'Resolved'
                        THEN 1 ELSE 0 END), 0) AS resolved_count,
                    COALESCE(SUM(CASE WHEN status = 'Closed'
                        THEN 1 ELSE 0 END), 0) AS closed_count,
                    COALESCE(SUM(CASE WHEN status = 'False Positive'
                        THEN 1 ELSE 0 END), 0) AS false_positive_count
                FROM threats_v2
                """).fetchone()
            latest_rows = conn.execute(
                "SELECT * FROM threats_v2 ORDER BY created_at DESC LIMIT 6"
            ).fetchall()
        r = agg
        total = int(r["total"])
        open_cases = int(r["open_cases"])
        critical = int(r["critical_count"])
        unassigned = int(r["unassigned_count"])
        malicious = int(r["malicious_count"])
        benign = int(r["benign_count"])
        new_count = int(r["new_count"])
        investigating_count = int(r["investigating_count"])
        escalated_count = int(r["escalated_count"])
        resolved_count = int(r["resolved_count"])
        closed_count = int(r["closed_count"])
        false_positive_count = int(r["false_positive_count"])
        latest = [_sqlite_row_to_dict(row) for row in latest_rows]
        return {
            "total": total,
            "open_cases": open_cases,
            "critical_count": critical,
            "unassigned_count": unassigned,
            "malicious_count": malicious,
            "benign_count": benign,
            "new_count": new_count,
            "investigating_count": investigating_count,
            "escalated_count": escalated_count,
            "resolved_count": resolved_count,
            "closed_count": closed_count,
            "false_positive_count": false_positive_count,
            "latest_detections": latest,
            "generated_at": _utcnow_iso(),
        }

    def list_users(self, active_only: bool = True) -> List[Dict[str, Any]]:
        q = "SELECT * FROM app_users"
        params: tuple = ()
        if active_only:
            q += " WHERE is_active = 1"
        q += " ORDER BY display_name COLLATE NOCASE"
        with self._connect() as conn:
            rows = conn.execute(q, params).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                _serialize_user_out(
                    {
                        "id": r["id"],
                        "email": r["email"],
                        "display_name": r["display_name"],
                        "role": r["role"],
                        "is_active": bool(r["is_active"]),
                    }
                )
            )
        return out

    def list_analysts(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM app_users WHERE is_active = 1 AND role = 'analyst' "
                "ORDER BY display_name COLLATE NOCASE"
            ).fetchall()
        return [
            _serialize_user_out(
                {
                    "id": r["id"],
                    "email": r["email"],
                    "display_name": r["display_name"],
                    "role": r["role"],
                    "is_active": bool(r["is_active"]),
                }
            )
            for r in rows
        ]

    def create_user(
        self,
        email: str,
        display_name: str,
        role: str,
        password: Optional[str] = None,
    ) -> Dict[str, Any]:
        from services.auth import hash_password

        em = (email or "").strip().lower()
        dn = (display_name or "").strip()
        rl = _normalize_role(role)
        if not em or "@" not in em:
            raise ValueError("valid email is required")
        if not dn:
            raise ValueError("display_name is required")
        pw_raw = _validate_new_plain_password(password)
        pw_hash = hash_password(pw_raw)
        uid = str(uuid.uuid4())
        now = _utcnow_iso()
        with self._write_lock, self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO app_users (
                        id, email, display_name, role, is_active,
                        created_at, updated_at, password_hash
                    ) VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (uid, em, dn, rl, now, now, pw_hash),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError("email already exists") from exc
        row = self.get_user_by_id(uid)
        assert row is not None
        return row

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        em = (email or "").strip().lower()
        if not em:
            return None
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM app_users WHERE lower(email) = ? LIMIT 1", (em,)
            ).fetchone()
        if not r:
            return None
        return _serialize_user_out(
            {
                "id": r["id"],
                "email": r["email"],
                "display_name": r["display_name"],
                "role": r["role"],
                "is_active": bool(r["is_active"]),
            }
        )

    def fetch_user_credentials_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        em = (email or "").strip().lower()
        if not em:
            return None
        with self._connect() as conn:
            r = conn.execute(
                """
                SELECT id, email, display_name, role, is_active, password_hash
                FROM app_users WHERE lower(email) = ? LIMIT 1
                """,
                (em,),
            ).fetchone()
        if not r:
            return None
        return {
            "id": r["id"],
            "email": r["email"],
            "display_name": r["display_name"],
            "role": r["role"],
            "is_active": bool(r["is_active"]),
            "password_hash": str(r["password_hash"] or ""),
        }

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        if not user_id:
            return None
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM app_users WHERE id = ? LIMIT 1", (str(user_id),)
            ).fetchone()
        if not r:
            return None
        return _serialize_user_out(
            {
                "id": r["id"],
                "email": r["email"],
                "display_name": r["display_name"],
                "role": r["role"],
                "is_active": bool(r["is_active"]),
            }
        )

    def fetch_user_credentials_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        if not user_id:
            return None
        with self._connect() as conn:
            r = conn.execute(
                """
                SELECT id, email, display_name, role, is_active, password_hash
                FROM app_users WHERE id = ? LIMIT 1
                """,
                (str(user_id),),
            ).fetchone()
        if not r:
            return None
        return {
            "id": r["id"],
            "email": r["email"],
            "display_name": r["display_name"],
            "role": r["role"],
            "is_active": bool(r["is_active"]),
            "password_hash": str(r["password_hash"] or ""),
        }

    def update_user(
        self, user_id: str, fields: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]:
        uid = str(user_id)
        if not uid:
            return None
        allowed_present = {"email", "display_name", "role", "is_active"} & fields.keys()
        if not allowed_present:
            return self.get_user_by_id(uid)
        patch: Dict[str, Any] = {}
        if "email" in fields:
            em = (fields["email"] or "").strip().lower()
            if not em or "@" not in em:
                raise ValueError("valid email is required")
            patch["email"] = em
        if "display_name" in fields:
            dn = (fields["display_name"] or "").strip()
            if not dn:
                raise ValueError("display_name is required")
            patch["display_name"] = dn
        if "role" in fields:
            patch["role"] = _normalize_role(str(fields["role"]))
        if "is_active" in fields:
            patch["is_active"] = bool(fields["is_active"])
        now = _utcnow_iso()
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                "SELECT id FROM app_users WHERE id = ?", (uid,)
            ).fetchone()
            if not cur:
                return None
            if "email" in patch:
                conflict = conn.execute(
                    "SELECT id FROM app_users WHERE lower(email) = ? AND id != ?",
                    (patch["email"], uid),
                ).fetchone()
                if conflict:
                    raise ValueError("email already exists")
            sets: List[str] = []
            vals: List[Any] = []
            if "email" in patch:
                sets.append("email = ?")
                vals.append(patch["email"])
            if "display_name" in patch:
                sets.append("display_name = ?")
                vals.append(patch["display_name"])
            if "role" in patch:
                sets.append("role = ?")
                vals.append(patch["role"])
            if "is_active" in patch:
                sets.append("is_active = ?")
                vals.append(1 if patch["is_active"] else 0)
            sets.append("updated_at = ?")
            vals.append(now)
            vals.append(uid)
            conn.execute(
                f"UPDATE app_users SET {', '.join(sets)} WHERE id = ?",
                vals,
            )
            conn.commit()
        return self.get_user_by_id(uid)

    def update_user_password(self, user_id: str, new_password: str) -> None:
        from services.auth import hash_password

        uid = str(user_id)
        if not uid:
            raise ValueError("user not found")
        raw = _validate_new_plain_password(new_password)
        h = hash_password(raw)
        now = _utcnow_iso()
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE app_users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (h, now, uid),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError("user not found")

    def deactivate_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        return self.update_user(user_id, {"is_active": False})

    def count_active_admins(self) -> int:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT COUNT(*) AS n FROM app_users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()
        try:
            return int(r[0]) if r is not None else 0
        except (TypeError, ValueError):
            return 0

    def create_case_event(
        self,
        threat_id: str,
        event_type: str,
        title: str,
        description: Optional[str] = None,
        actor: Optional[Mapping[str, Any]] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        tid = str(threat_id).strip()
        et = (event_type or "").strip()
        if not tid:
            raise ValueError("threat_id is required")
        if et not in _CASE_EVENT_TYPES:
            raise ValueError(f"invalid event_type: {event_type}")
        tl = (title or "").strip()
        if not tl:
            raise ValueError("title is required")
        aid = ae = an = ar = None
        if actor and isinstance(actor, Mapping):
            aid = str(actor["id"]) if actor.get("id") else None
            ae = actor.get("email")
            an = actor.get("display_name")
            ar = actor.get("role")
        meta_dict: Dict[str, Any] = dict(metadata) if metadata else {}
        meta_json = json.dumps(meta_dict)
        eid = str(uuid.uuid4())
        now = _utcnow_iso()
        with self._write_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO case_events (
                    id, threat_id, actor_user_id, actor_email, actor_name, actor_role,
                    event_type, old_value, new_value, title, description, metadata, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    tid,
                    aid,
                    ae,
                    an,
                    ar,
                    et,
                    old_value,
                    new_value,
                    tl,
                    description,
                    meta_json,
                    now,
                ),
            )
            conn.commit()
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM case_events WHERE id = ?", (eid,)
            ).fetchone()
        assert r is not None
        return _serialize_case_event_out(dict(r))

    def list_case_events(self, threat_id: str) -> List[Dict[str, Any]]:
        tid = str(threat_id).strip()
        if not tid:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM case_events WHERE threat_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (tid,),
            ).fetchall()
        return [_serialize_case_event_out(dict(r)) for r in rows]

    def add_case_note(
        self,
        threat_id: str,
        note_text: str,
        actor: Mapping[str, Any],
    ) -> Dict[str, Any]:
        text = (note_text or "").strip()
        if not text:
            raise ValueError("note_text is required")
        return self.create_case_event(
            threat_id,
            "analyst_note_added",
            "Analyst note added",
            description=text,
            actor=actor,
        )

    def assign_threat(
        self,
        threat_id: str,
        assignee_user_id: Optional[str],
        assigned_by_user_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        tid = str(threat_id)
        if assignee_user_id:
            assignee = self.get_user_by_id(str(assignee_user_id))
            if not assignee or not assignee.get("is_active"):
                return None
            at_iso = _utcnow_iso()
            legacy = assignee.get("display_name") or assignee.get("email")
            clean_assigner = str(assigned_by_user_id) if assigned_by_user_id else None
            with self._write_lock, self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE threats_v2 SET
                        assigned_to_user_id = ?,
                        assigned_to_email = ?,
                        assigned_to_name = ?,
                        assigned_by = ?,
                        assigned_at = ?,
                        assigned_to = ?
                    WHERE id = ?
                    """,
                    (
                        str(assignee["id"]),
                        assignee.get("email"),
                        assignee.get("display_name"),
                        clean_assigner,
                        at_iso,
                        legacy,
                        tid,
                    ),
                )
                conn.commit()
                if cur.rowcount == 0:
                    return None
            return self.get_threat_by_id(tid)
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE threats_v2 SET
                    assigned_to_user_id = NULL,
                    assigned_to_email = NULL,
                    assigned_to_name = NULL,
                    assigned_by = NULL,
                    assigned_at = NULL,
                    assigned_to = NULL
                WHERE id = ?
                """,
                (tid,),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_threat_by_id(tid)


def _sqlite_row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    def _json_load(val: Any, default: Any) -> Any:
        if val is None or val == "":
            return default
        try:
            return json.loads(val)
        except (TypeError, ValueError):
            return default

    rk = set(row.keys())

    def _col(name: str, default: Any = None) -> Any:
        return row[name] if name in rk else default

    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "source": row["source"],
        "indicator": row["indicator"],
        "indicator_type": row["indicator_type"],
        "verdict": row["verdict"],
        "attack_type": row["attack_type"],
        "ml_probability": row["ml_probability"],
        "confidence_level": row["confidence_level"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "severity": row["severity"],
        "recommended_action": row["recommended_action"],
        "recommended_fix": row["recommended_fix"],
        "explanation": row["explanation"],
        "otx_reputation": row["otx_reputation"],
        "otx_pulse_count": row["otx_pulse_count"],
        "otx_tags": _json_load(row["otx_tags"], []),
        "routing_model": row["routing_model"],
        "routing_confidence": row["routing_confidence"],
        "evidence_basis": row["evidence_basis"],
        "raw_input": _json_load(row["raw_input"], {}),
        "full_result": _json_load(row["full_result"], {}),
        "threat_intel": _json_load(_col("threat_intel", "{}"), {}),
        "status": row["status"],
        "assigned_to": row["assigned_to"],
        "email_sent": bool(row["email_sent"]),
        "assigned_to_user_id": _col("assigned_to_user_id"),
        "assigned_to_email": _col("assigned_to_email"),
        "assigned_to_name": _col("assigned_to_name"),
        "assigned_by": _col("assigned_by"),
        "assigned_at": _col("assigned_at"),
    }


class SupabaseThreatDB(ThreatDB):

    backend = "supabase"

    def __init__(
        self,
        url: Optional[str] = None,
        service_role_key: Optional[str] = None,
        table: str = "threats",
    ) -> None:
        try:
            from supabase import create_client
        except Exception as exc:
            raise RuntimeError(
                "supabase Python client is not installed. "
                "Run `pip install -r requirements.txt`."
            ) from exc

        self._url = url or os.getenv("SUPABASE_URL", "")
        key = service_role_key or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
        if not self._url or not key:
            raise RuntimeError(
                "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set "
                "in the environment to use the Supabase backend."
            )
        self._table_name = table
        self._client = create_client(self._url, key)

        try:
            self._client.table(table).select("id").limit(1).execute()
        except Exception as exc:
            raise RuntimeError(f"Supabase probe failed: {exc}") from exc

    @property
    def _table(self):
        return self._client.table(self._table_name)

    @property
    def _app_users(self):
        return self._client.table("app_users")

    @property
    def _case_events(self):
        return self._client.table("case_events")

    def save_threat(self, threat: Mapping[str, Any]) -> str:
        row = _normalize_payload(threat)

        resp = self._table.insert(row).execute()
        data = getattr(resp, "data", None) or []
        if data and isinstance(data, list):
            return str(data[0].get("id") or row["id"])
        return row["id"]

    def mark_email_sent(self, threat_id: str, sent: bool = True) -> None:
        self._table.update({"email_sent": bool(sent)}).eq(
            "id", str(threat_id)
        ).execute()

    def update_threat(
        self, threat_id: str, patch: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]:
        allowed = {"status", "assigned_to", "email_sent"}
        clean: Dict[str, Any] = {}
        for key, val in patch.items():
            if key not in allowed:
                continue
            if key == "status":
                val = str(val or "").strip()
                if val not in _VALID_STATUSES:
                    continue
            if key == "email_sent":
                val = bool(_to_bool(val))
            clean[key] = val
        if not clean:
            return self.get_threat_by_id(threat_id)
        resp = self._table.update(clean).eq("id", str(threat_id)).execute()
        data = getattr(resp, "data", None) or []
        if data and isinstance(data, list):
            return _coerce_supabase_row(data[0])
        return self.get_threat_by_id(threat_id)

    def get_all_threats(
        self,
        limit: int = 200,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 200), 1000))
        offset = max(0, int(offset or 0))
        q = self._table.select("*").order("created_at", desc=True)
        if status:
            q = q.eq("status", status)
        resp = q.range(offset, offset + limit - 1).execute()
        data = getattr(resp, "data", None) or []
        return [_coerce_supabase_row(r) for r in data]

    def get_threat_by_id(self, threat_id: str) -> Optional[Dict[str, Any]]:
        resp = self._table.select("*").eq("id", str(threat_id)).limit(1).execute()
        data = getattr(resp, "data", None) or []
        if not data:
            return None
        return _coerce_supabase_row(data[0])

    def get_stats(self) -> Dict[str, Any]:

        total = self._count(self._table.select("id", count="exact").limit(1))
        open_cases = self._count(
            self._table.select("id", count="exact")
            .in_("status", ["New", "In Review", "Investigating", "Escalated"])
            .limit(1)
        )
        critical = self._count(
            self._table.select("id", count="exact")
            .in_("severity", ["Critical", "critical", "CRITICAL"])
            .limit(1)
        )
        critical += self._count(
            self._table.select("id", count="exact")
            .in_("risk_level", ["CRITICAL", "Critical"])
            .neq("severity", "Critical")
            .limit(1)
        )
        unassigned = self._count(
            self._table.select("id", count="exact")
            .is_("assigned_to_user_id", None)
            .is_("assigned_to_email", None)
            .not_.in_("status", ["Closed", "Resolved", "False Positive"])
            .limit(1)
        )
        malicious = self._count(
            self._table.select("id", count="exact").eq("verdict", "MALICIOUS").limit(1)
        )
        benign = self._count(
            self._table.select("id", count="exact")
            .in_("verdict", ["BENIGN", "LIKELY BENIGN", "LIKELY_BENIGN"])
            .limit(1)
        )
        new_count = self._count(
            self._table.select("id", count="exact").eq("status", "New").limit(1)
        )
        investigating_count = self._count(
            self._table.select("id", count="exact")
            .in_("status", ["Investigating", "In Review"])
            .limit(1)
        )
        escalated_count = self._count(
            self._table.select("id", count="exact").eq("status", "Escalated").limit(1)
        )
        resolved_count = self._count(
            self._table.select("id", count="exact").eq("status", "Resolved").limit(1)
        )
        closed_count = self._count(
            self._table.select("id", count="exact").eq("status", "Closed").limit(1)
        )
        false_positive_count = self._count(
            self._table.select("id", count="exact")
            .eq("status", "False Positive")
            .limit(1)
        )
        latest_resp = (
            self._table.select("*").order("created_at", desc=True).limit(6).execute()
        )
        latest = [
            _coerce_supabase_row(r) for r in (getattr(latest_resp, "data", None) or [])
        ]
        return {
            "total": total,
            "open_cases": open_cases,
            "critical_count": critical,
            "unassigned_count": unassigned,
            "malicious_count": malicious,
            "benign_count": benign,
            "new_count": new_count,
            "investigating_count": investigating_count,
            "escalated_count": escalated_count,
            "resolved_count": resolved_count,
            "closed_count": closed_count,
            "false_positive_count": false_positive_count,
            "latest_detections": latest,
            "generated_at": _utcnow_iso(),
        }

    @staticmethod
    def _count(query) -> int:
        try:
            resp = query.execute()
        except Exception:
            return 0
        count = getattr(resp, "count", None)
        if count is None:
            data = getattr(resp, "data", None) or []
            return len(data)
        try:
            return int(count)
        except (TypeError, ValueError):
            return 0

    def get_status(self) -> Dict[str, Any]:
        try:
            self._table.select("id").limit(1).execute()
            return {"backend": "supabase", "ok": True, "error": None}
        except Exception as exc:
            return {"backend": "supabase", "ok": False, "error": str(exc)}

    def list_users(self, active_only: bool = True) -> List[Dict[str, Any]]:
        q = self._app_users.select("*")
        if active_only:
            q = q.eq("is_active", True)
        resp = q.order("display_name").execute()
        data = getattr(resp, "data", None) or []
        return [_serialize_user_out(r) for r in data]

    def list_analysts(self) -> List[Dict[str, Any]]:
        resp = (
            self._app_users.select("*")
            .eq("is_active", True)
            .eq("role", "analyst")
            .order("display_name")
            .execute()
        )
        data = getattr(resp, "data", None) or []
        return [_serialize_user_out(r) for r in data]

    def create_user(
        self,
        email: str,
        display_name: str,
        role: str,
        password: Optional[str] = None,
    ) -> Dict[str, Any]:
        from services.auth import hash_password

        em = (email or "").strip().lower()
        dn = (display_name or "").strip()
        rl = _normalize_role(role)
        if not em or "@" not in em:
            raise ValueError("valid email is required")
        if not dn:
            raise ValueError("display_name is required")
        pw_raw = _validate_new_plain_password(password)
        payload = {
            "email": em,
            "display_name": dn,
            "role": rl,
            "is_active": True,
            "password_hash": hash_password(pw_raw),
        }
        resp = self._app_users.insert(payload).execute()
        data = getattr(resp, "data", None) or []
        if data and isinstance(data, list):
            return _serialize_user_out(data[0])
        got = self.get_user_by_email(em)
        if got:
            return got
        raise RuntimeError("user insert did not return a row")

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        em = (email or "").strip().lower()
        if not em:
            return None
        resp = self._app_users.select("*").eq("email", em).limit(1).execute()
        data = getattr(resp, "data", None) or []
        if not data:
            return None
        return _serialize_user_out(data[0])

    def fetch_user_credentials_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        em = (email or "").strip().lower()
        if not em:
            return None
        resp = (
            self._app_users.select(
                "id, email, display_name, role, is_active, password_hash"
            )
            .eq("email", em)
            .limit(1)
            .execute()
        )
        data = getattr(resp, "data", None) or []
        if not data:
            return None
        row = data[0]
        return {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "is_active": bool(row.get("is_active", True)),
            "password_hash": str(row.get("password_hash") or ""),
        }

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        if not user_id:
            return None
        resp = self._app_users.select("*").eq("id", str(user_id)).limit(1).execute()
        data = getattr(resp, "data", None) or []
        if not data:
            return None
        return _serialize_user_out(data[0])

    def fetch_user_credentials_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        if not user_id:
            return None
        resp = (
            self._app_users.select(
                "id, email, display_name, role, is_active, password_hash"
            )
            .eq("id", str(user_id))
            .limit(1)
            .execute()
        )
        data = getattr(resp, "data", None) or []
        if not data:
            return None
        row = data[0]
        return {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "is_active": bool(row.get("is_active", True)),
            "password_hash": str(row.get("password_hash") or ""),
        }

    def update_user(
        self, user_id: str, fields: Mapping[str, Any]
    ) -> Optional[Dict[str, Any]]:
        uid = str(user_id)
        if not uid:
            return None
        if not self.get_user_by_id(uid):
            return None
        if not ({"email", "display_name", "role", "is_active"} & fields.keys()):
            return self.get_user_by_id(uid)
        body: Dict[str, Any] = {}
        if "email" in fields:
            em = (fields["email"] or "").strip().lower()
            if not em or "@" not in em:
                raise ValueError("valid email is required")
            body["email"] = em
        if "display_name" in fields:
            dn = (fields["display_name"] or "").strip()
            if not dn:
                raise ValueError("display_name is required")
            body["display_name"] = dn
        if "role" in fields:
            body["role"] = _normalize_role(str(fields["role"]))
        if "is_active" in fields:
            body["is_active"] = bool(fields["is_active"])
        body["updated_at"] = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        if "email" in body:
            clash_resp = (
                self._app_users.select("id")
                .eq("email", body["email"])
                .neq("id", uid)
                .limit(1)
                .execute()
            )
            clash_rows = getattr(clash_resp, "data", None) or []
            if clash_rows:
                raise ValueError("email already exists")
        self._app_users.update(body).eq("id", uid).execute()
        return self.get_user_by_id(uid)

    def update_user_password(self, user_id: str, new_password: str) -> None:
        from services.auth import hash_password

        uid = str(user_id)
        if not uid:
            raise ValueError("user not found")
        if not self.get_user_by_id(uid):
            raise ValueError("user not found")
        raw = _validate_new_plain_password(new_password)
        h = hash_password(raw)
        ts = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        self._app_users.update({"password_hash": h, "updated_at": ts}).eq(
            "id", uid
        ).execute()

    def deactivate_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        return self.update_user(user_id, {"is_active": False})

    def count_active_admins(self) -> int:
        q = (
            self._app_users.select("id", count="exact")
            .eq("role", "admin")
            .eq("is_active", True)
            .limit(1)
        )
        return self._count(q)

    def create_case_event(
        self,
        threat_id: str,
        event_type: str,
        title: str,
        description: Optional[str] = None,
        actor: Optional[Mapping[str, Any]] = None,
        old_value: Optional[str] = None,
        new_value: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        tid = str(threat_id).strip()
        et = (event_type or "").strip()
        if not tid:
            raise ValueError("threat_id is required")
        if et not in _CASE_EVENT_TYPES:
            raise ValueError(f"invalid event_type: {event_type}")
        tl = (title or "").strip()
        if not tl:
            raise ValueError("title is required")
        body: Dict[str, Any] = {
            "threat_id": tid,
            "event_type": et,
            "title": tl,
            "description": description,
            "old_value": old_value,
            "new_value": new_value,
            "metadata": dict(metadata) if metadata else {},
        }
        if actor and isinstance(actor, Mapping):
            if actor.get("id"):
                body["actor_user_id"] = str(actor["id"])
            if actor.get("email"):
                body["actor_email"] = actor.get("email")
            if actor.get("display_name"):
                body["actor_name"] = actor.get("display_name")
            if actor.get("role"):
                body["actor_role"] = actor.get("role")
        resp = self._case_events.insert(body).execute()
        data = getattr(resp, "data", None) or []
        if data and isinstance(data, list):
            return _serialize_case_event_out(data[0])
        raise RuntimeError("case_events insert did not return a row")

    def list_case_events(self, threat_id: str) -> List[Dict[str, Any]]:
        tid = str(threat_id).strip()
        if not tid:
            return []
        resp = (
            self._case_events.select("*")
            .eq("threat_id", tid)
            .order("created_at", desc=True)
            .execute()
        )
        rows = getattr(resp, "data", None) or []
        return [_serialize_case_event_out(r) for r in rows]

    def add_case_note(
        self,
        threat_id: str,
        note_text: str,
        actor: Mapping[str, Any],
    ) -> Dict[str, Any]:
        text = (note_text or "").strip()
        if not text:
            raise ValueError("note_text is required")
        return self.create_case_event(
            threat_id,
            "analyst_note_added",
            "Analyst note added",
            description=text,
            actor=actor,
        )

    def assign_threat(
        self,
        threat_id: str,
        assignee_user_id: Optional[str],
        assigned_by_user_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        tid = str(threat_id)
        if assignee_user_id:
            assignee = self.get_user_by_id(str(assignee_user_id))
            if not assignee or not assignee.get("is_active"):
                return None
            legacy = assignee.get("display_name") or assignee.get("email")
            payload = {
                "assigned_to_user_id": str(assignee["id"]),
                "assigned_to_email": assignee.get("email"),
                "assigned_to_name": assignee.get("display_name"),
                "assigned_by": (
                    str(assigned_by_user_id) if assigned_by_user_id else None
                ),
                "assigned_at": datetime.now(timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
                "assigned_to": legacy,
            }
        else:
            payload = {
                "assigned_to_user_id": None,
                "assigned_to_email": None,
                "assigned_to_name": None,
                "assigned_by": None,
                "assigned_at": None,
                "assigned_to": None,
            }
        resp = self._table.update(payload).eq("id", tid).execute()
        data = getattr(resp, "data", None) or []
        if data and isinstance(data, list):
            return _coerce_supabase_row(data[0])
        return self.get_threat_by_id(tid)


def _coerce_supabase_row(row: Dict[str, Any]) -> Dict[str, Any]:

    def _json_or_default(val: Any, default: Any) -> Any:
        if val is None:
            return default
        if isinstance(val, (dict, list)):
            return val
        if isinstance(val, str):
            try:
                return json.loads(val)
            except ValueError:
                return default
        return default

    return {
        "id": str(row.get("id")) if row.get("id") is not None else None,
        "created_at": row.get("created_at"),
        "source": row.get("source"),
        "indicator": row.get("indicator"),
        "indicator_type": row.get("indicator_type"),
        "verdict": row.get("verdict"),
        "attack_type": row.get("attack_type"),
        "ml_probability": row.get("ml_probability"),
        "confidence_level": row.get("confidence_level"),
        "risk_score": row.get("risk_score"),
        "risk_level": row.get("risk_level"),
        "severity": row.get("severity"),
        "recommended_action": row.get("recommended_action"),
        "recommended_fix": row.get("recommended_fix"),
        "explanation": row.get("explanation"),
        "otx_reputation": row.get("otx_reputation"),
        "otx_pulse_count": row.get("otx_pulse_count"),
        "otx_tags": _json_or_default(row.get("otx_tags"), []),
        "routing_model": row.get("routing_model"),
        "routing_confidence": row.get("routing_confidence"),
        "evidence_basis": row.get("evidence_basis"),
        "raw_input": _json_or_default(row.get("raw_input"), {}),
        "full_result": _json_or_default(row.get("full_result"), {}),
        "threat_intel": _json_or_default(row.get("threat_intel"), {}),
        "status": row.get("status") or "New",
        "assigned_to": row.get("assigned_to"),
        "email_sent": bool(row.get("email_sent")),
        "assigned_to_user_id": row.get("assigned_to_user_id"),
        "assigned_to_email": row.get("assigned_to_email"),
        "assigned_to_name": row.get("assigned_to_name"),
        "assigned_by": row.get("assigned_by"),
        "assigned_at": row.get("assigned_at"),
    }


_DEFAULT_DB_INSTANCE: Optional[ThreatDB] = None
_DEFAULT_DB_LOCK = threading.Lock()


def _select_backend() -> str:
    raw = (os.getenv("DB_BACKEND") or "").strip().lower()
    if raw in ("", "sqlite"):
        return "sqlite"
    if raw == "supabase":
        return "supabase"
    raise RuntimeError(
        "Invalid DB_BACKEND={!r}; expected 'supabase', 'sqlite', or unset/empty.".format(
            os.getenv("DB_BACKEND")
        )
    )


def _build_db() -> ThreatDB:

    print("[services.db] DB_BACKEND=", repr(os.getenv("DB_BACKEND")))
    url = (os.getenv("SUPABASE_URL") or "").strip()
    key = (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    print("[services.db] SUPABASE_URL exists=", bool(url))
    print("[services.db] SERVICE_ROLE_KEY exists=", bool(key))
    backend = _select_backend()

    if backend == "supabase":
        try:
            inst = SupabaseThreatDB()
        except Exception as exc:
            raise RuntimeError(
                "DB_BACKEND=supabase but SupabaseThreatDB failed to initialize: "
                f"{exc}"
            ) from exc
        print("[services.db] Using SupabaseThreatDB")
        return inst

    print("[services.db] Using SqliteThreatDB")
    return SqliteThreatDB()


def get_default_db() -> ThreatDB:
    global _DEFAULT_DB_INSTANCE
    if _DEFAULT_DB_INSTANCE is None:
        with _DEFAULT_DB_LOCK:
            if _DEFAULT_DB_INSTANCE is None:
                _DEFAULT_DB_INSTANCE = _build_db()
    return _DEFAULT_DB_INSTANCE


def reset_default_db() -> None:
    global _DEFAULT_DB_INSTANCE
    with _DEFAULT_DB_LOCK:
        _DEFAULT_DB_INSTANCE = None


def get_status() -> Dict[str, Any]:
    raw_backend = (os.getenv("DB_BACKEND") or "").strip().lower()
    try:
        status = get_default_db().get_status()
    except Exception as exc:
        err_msg = str(exc)
        if raw_backend == "supabase":
            status = {"backend": "supabase", "ok": False, "error": err_msg}
        elif raw_backend in ("", "sqlite"):
            status = {"backend": "sqlite", "ok": False, "error": err_msg}
        else:
            status = {"backend": "unknown", "ok": False, "error": err_msg}
    status["configured"] = bool(
        os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    )
    return status


def save_threat(threat: Mapping[str, Any]) -> str:
    return get_default_db().save_threat(threat)


def get_all_threats(
    limit: int = 200, offset: int = 0, status: Optional[str] = None
) -> List[Dict[str, Any]]:
    return get_default_db().get_all_threats(limit=limit, offset=offset, status=status)


def get_threat_by_id(threat_id: str) -> Optional[Dict[str, Any]]:
    return get_default_db().get_threat_by_id(threat_id)


def update_threat(threat_id: str, patch: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    return get_default_db().update_threat(threat_id, patch)


def mark_email_sent(threat_id: str, sent: bool = True) -> None:
    get_default_db().mark_email_sent(threat_id, sent)


def get_stats() -> Dict[str, Any]:
    return get_default_db().get_stats()


__all__ = [
    "ThreatDB",
    "SqliteThreatDB",
    "SupabaseThreatDB",
    "get_default_db",
    "reset_default_db",
    "get_status",
    "save_threat",
    "get_all_threats",
    "get_threat_by_id",
    "update_threat",
    "mark_email_sent",
    "get_stats",
    "PERSISTED_FIELDS",
]
