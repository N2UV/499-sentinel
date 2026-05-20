from __future__ import annotations

import os
from typing import Any, Dict, Optional, Tuple

from flask import Blueprint, Flask, jsonify, request

from services.auth import (
    AUTH_FALLBACK_HEADER,
    AUTH_OK,
    AUTH_TOKEN_EXPIRED,
    AUTH_USER_MISSING,
    create_access_token,
    get_auth_user_from_request,
    verify_password,
)
from services.case_event_logging import log_case_event
from services.db import (
    get_default_db,
    get_status as get_db_status,
)
from services.pipeline import get_assistant, process_threat

_CORS_DEFAULT_ORIGINS = "*"


_OTX_HEX = set("0123456789abcdef")


def _otx_status() -> Dict[str, Any]:
    raw = (os.getenv("OTX_API_KEY") or "").strip().strip('"').strip("'").lower()
    configured = (
        len(raw) == 64
        and all(c in _OTX_HEX for c in raw)
        and not raw.startswith("your_")
    )
    return {
        "configured": bool(configured),
        "status": "ok" if configured else "mock",
    }


def _supabase_status() -> Dict[str, Any]:
    db_status = get_db_status()
    return {
        "configured": bool(
            os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_SERVICE_ROLE_KEY")
        ),
        "status": "ok" if db_status.get("ok") else "error",
        "backend": db_status.get("backend"),
        "error": db_status.get("error"),
    }


def _x_user_email() -> str:
    return (request.headers.get("X-User-Email") or "").strip().lower()


def require_auth() -> Tuple[Optional[Dict[str, Any]], Any]:
    jwt_user, tag = get_auth_user_from_request(request)
    if tag == AUTH_OK:
        return jwt_user, None
    if tag == AUTH_FALLBACK_HEADER:
        actor = _actor_user()
        if not actor:
            return None, (jsonify({"error": "authentication required"}), 401)
        return actor, None
    if tag == AUTH_TOKEN_EXPIRED:
        return None, (jsonify({"error": "Session expired"}), 401)
    if tag == AUTH_USER_MISSING:
        return None, (jsonify({"error": "User not found or inactive"}), 401)
    return None, (jsonify({"error": "Invalid token"}), 401)


def require_admin() -> Tuple[Optional[Dict[str, Any]], Any]:
    user, err = require_auth()
    if err:
        return None, err
    if user.get("role") != "admin":
        return None, (jsonify({"error": "admin access required"}), 403)
    return user, None


def _actor_user() -> Optional[Dict[str, Any]]:
    em = _x_user_email()
    if not em:
        return None
    u = get_default_db().get_user_by_email(em)
    if not u or not u.get("is_active", True):
        return None
    return u


def _assignee_row_label(row: Optional[Dict[str, Any]]) -> str:
    if not row:
        return "Unassigned"
    uid = row.get("assigned_to_user_id")
    if not uid:
        return "Unassigned"
    name = (row.get("assigned_to_name") or "").strip()
    email = (row.get("assigned_to_email") or "").strip()
    if name and email:
        return f"{name} ({email})"
    return name or email or str(uid)


def _actor_event_payload(actor: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not actor:
        return None
    return {
        "id": actor.get("id"),
        "email": actor.get("email"),
        "display_name": actor.get("display_name"),
        "role": actor.get("role"),
    }


def _make_blueprint() -> Blueprint:
    bp = Blueprint("platform_api", __name__, url_prefix="/api")

    @bp.get("/health")
    def health() -> Any:

        try:
            get_assistant()
            model_ready = True
            model_error = None
        except Exception as exc:
            model_ready = False
            model_error = str(exc)

        otx = _otx_status()
        supabase = _supabase_status()
        backend_ok = supabase.get("status") == "ok"
        overall_status = "ok" if (model_ready and backend_ok) else "degraded"

        mode = "live" if (otx["status"] == "ok" and backend_ok) else "mock"

        body = {
            "service": "ai-threat-intelligence-platform",
            "status": overall_status,
            "mode": mode,
            "model_loaded": model_ready,
            "model_error": model_error,
            "otx": otx,
            "supabase": supabase,
            "version": "1.0.0",
        }
        return jsonify(body), (200 if model_ready else 503)

    @bp.get("/threats")
    def list_threats() -> Any:
        try:
            limit = int(request.args.get("limit", 100))
            offset = int(request.args.get("offset", 0))
        except ValueError:
            return jsonify({"error": "limit and offset must be integers"}), 400
        status = request.args.get("status") or None
        threats = get_default_db().get_all_threats(
            limit=limit, offset=offset, status=status
        )
        return jsonify({"items": threats, "count": len(threats)}), 200

    @bp.get("/threats/<string:threat_id>")
    def get_threat(threat_id: str) -> Any:
        threat = get_default_db().get_threat_by_id(threat_id)
        if not threat:
            return jsonify({"error": "threat not found", "id": threat_id}), 404
        return jsonify(threat), 200

    @bp.get("/threats/<string:threat_id>/events")
    def list_threat_events(threat_id: str) -> Any:
        db = get_default_db()
        if not db.get_threat_by_id(threat_id):
            return jsonify({"error": "threat not found", "id": threat_id}), 404
        items = db.list_case_events(threat_id)
        return jsonify({"items": items, "count": len(items)}), 200

    @bp.post("/threats/<string:threat_id>/notes")
    def add_threat_note(threat_id: str) -> Any:
        actor, auth_err = require_auth()
        if auth_err:
            return auth_err
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        note = payload.get("note")
        if note is None or not str(note).strip():
            return jsonify({"error": "note is required"}), 400
        db = get_default_db()
        row = db.get_threat_by_id(threat_id)
        if not row:
            return jsonify({"error": "threat not found", "id": threat_id}), 404
        if actor.get("role") == "analyst":
            aid = str(row.get("assigned_to_user_id") or "")
            if aid != str(actor["id"]):
                return (
                    jsonify(
                        {
                            "error": "analysts may only add notes to cases assigned to them"
                        }
                    ),
                    403,
                )
        try:
            created = db.add_case_note(
                threat_id, str(note), _actor_event_payload(actor) or {}
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(created), 201

    @bp.patch("/threats/<string:threat_id>")
    def update_threat(threat_id: str) -> Any:

        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        allowed_keys = {"status", "assigned_to", "email_sent"}
        patch = {k: v for k, v in payload.items() if k in allowed_keys}
        if not patch:
            return (
                jsonify(
                    {
                        "error": "no allowed fields in patch",
                        "allowed": sorted(allowed_keys),
                    }
                ),
                400,
            )
        db = get_default_db()
        before = db.get_threat_by_id(threat_id)

        actor = db.get_user_by_email(_x_user_email()) if _x_user_email() else None
        if actor and actor.get("role") == "analyst" and "assigned_to" in patch:
            before_assign = before
            val = patch.pop("assigned_to")
            if val is None or val == "":
                row = db.get_threat_by_id(threat_id)
                if not row:
                    return jsonify({"error": "threat not found", "id": threat_id}), 404
                owns = str(row.get("assigned_to_user_id") or "") == str(actor["id"])
                if not owns:
                    return jsonify({"error": "not assigned to you"}), 403
                cleared = db.assign_threat(threat_id, None, None)
                if not cleared:
                    return jsonify({"error": "threat not found", "id": threat_id}), 404
                after_row = db.get_threat_by_id(threat_id)
                if before_assign is not None and after_row is not None:
                    log_case_event(
                        db,
                        threat_id=threat_id,
                        event_type="unassigned",
                        title="Case unassigned",
                        old_value=_assignee_row_label(before_assign),
                        new_value="Unassigned",
                        description="Case unassigned.",
                        actor=_actor_event_payload(actor),
                    )
            else:
                if isinstance(val, dict):
                    sval = str(val.get("name") or val.get("id") or "").strip()
                else:
                    sval = str(val).strip()
                em = (actor.get("email") or "").lower()
                dn = actor.get("display_name") or ""
                if sval.lower() != em and sval != dn:
                    return (
                        jsonify({"error": "analysts may only claim as themselves"}),
                        403,
                    )
                assigned = db.assign_threat(threat_id, str(actor["id"]), None)
                if not assigned:
                    return (
                        jsonify({"error": "threat not found or claim failed"}),
                        404,
                    )
                after_row = db.get_threat_by_id(threat_id)
                if before_assign is not None and after_row is not None:
                    new_l = _assignee_row_label(after_row)
                    log_case_event(
                        db,
                        threat_id=threat_id,
                        event_type="assigned",
                        title="Case assigned",
                        old_value=_assignee_row_label(before_assign),
                        new_value=new_l,
                        description=f"Case assigned to {new_l}.",
                        actor=_actor_event_payload(actor),
                    )
            if not patch:
                final = db.get_threat_by_id(threat_id)
                return jsonify(final), 200
        updated = db.update_threat(threat_id, patch)
        if updated is None:
            return jsonify({"error": "threat not found", "id": threat_id}), 404
        if (
            before
            and updated
            and "status" in patch
            and str(before.get("status") or "") != str(updated.get("status") or "")
        ):
            old_s = before.get("status")
            new_s = updated.get("status")
            log_case_event(
                db,
                threat_id=threat_id,
                event_type="status_changed",
                title="Status changed",
                old_value=str(old_s or ""),
                new_value=str(new_s or ""),
                description=f"Case status changed from {old_s} to {new_s}.",
                actor=_actor_event_payload(actor),
            )
        return jsonify(updated), 200

    @bp.patch("/threats/<string:threat_id>/assign")
    def assign_threat_route(threat_id: str) -> Any:

        admin, err = require_admin()
        if err:
            return err
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        if "assigned_to_user_id" not in payload:
            return (
                jsonify({"error": "assigned_to_user_id is required (or null)"}),
                400,
            )
        raw_uid = payload.get("assigned_to_user_id")
        assignee_id: Optional[str]
        if raw_uid is None or raw_uid == "":
            assignee_id = None
        else:
            assignee_id = str(raw_uid)
        db = get_default_db()
        before = db.get_threat_by_id(threat_id)
        updated = db.assign_threat(
            threat_id,
            assignee_id,
            str(admin["id"]) if admin else None,
        )
        if updated is None:
            return jsonify({"error": "threat not found or invalid assignee"}), 404
        if before is not None:
            old_l = _assignee_row_label(before)
            new_l = _assignee_row_label(updated)
            if assignee_id:
                log_case_event(
                    db,
                    threat_id=threat_id,
                    event_type="assigned",
                    title="Case assigned",
                    old_value=old_l,
                    new_value=new_l,
                    description=f"Case assigned to {new_l}.",
                    actor=_actor_event_payload(admin),
                )
            else:
                log_case_event(
                    db,
                    threat_id=threat_id,
                    event_type="unassigned",
                    title="Case unassigned",
                    old_value=old_l,
                    new_value="Unassigned",
                    description="Case unassigned.",
                    actor=_actor_event_payload(admin),
                )
        return jsonify(updated), 200

    @bp.post("/auth/login")
    def auth_login() -> Any:

        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        email = payload.get("email")
        password = payload.get("password")
        if not email or password is None or str(password) == "":
            return jsonify({"error": "email and password are required"}), 400
        db = get_default_db()
        row = db.fetch_user_credentials_by_email(str(email))
        if not row or not row.get("is_active", True):
            return jsonify({"error": "Invalid email or password"}), 401
        if not verify_password(str(password), str(row.get("password_hash") or "")):
            return jsonify({"error": "Invalid email or password"}), 401
        user_out = {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "is_active": bool(row.get("is_active", True)),
        }
        token = create_access_token(row)
        return (
            jsonify(
                {
                    "access_token": token,
                    "token_type": "Bearer",
                    "user": user_out,
                }
            ),
            200,
        )

    @bp.get("/users")
    def list_users() -> Any:
        raw_flag = (request.args.get("include_inactive") or "").strip().lower()
        include_inactive = raw_flag in ("1", "true", "yes")

        if include_inactive:
            admin, err = require_admin()
            if err:
                return err
            users = get_default_db().list_users(active_only=False)
        else:
            users = get_default_db().list_users(active_only=True)
        return jsonify({"items": users, "count": len(users)}), 200

    @bp.get("/users/analysts")
    def list_analysts() -> Any:
        analysts = get_default_db().list_analysts()
        return jsonify({"items": analysts, "count": len(analysts)}), 200

    @bp.post("/users")
    def create_user_route() -> Any:
        admin, err = require_admin()
        if err:
            return err
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        email = payload.get("email")
        display_name = payload.get("display_name")
        role = payload.get("role")
        password = payload.get("password")
        if not email or not display_name or not role:
            return (
                jsonify({"error": "email, display_name, and role are required"}),
                400,
            )
        if password is None or str(password).strip() == "":
            return jsonify({"error": "password is required (min 8 characters)"}), 400
        if len(str(password).strip()) < 8:
            return jsonify({"error": "password must be at least 8 characters"}), 400
        try:
            created = get_default_db().create_user(
                str(email),
                str(display_name),
                str(role),
                str(password),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(created), 201

    @bp.patch("/users/<string:target_user_id>")
    def patch_user_route(target_user_id: str) -> Any:

        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        db = get_default_db()
        actor, auth_err = require_auth()
        if auth_err:
            return auth_err
        if actor.get("role") == "admin":
            allowed = {"email", "display_name", "role", "is_active"}
            patch_body = {k: v for k, v in payload.items() if k in allowed}
            if not patch_body:
                return jsonify({"error": "no updatable fields"}), 400
            try:
                updated = db.update_user(target_user_id, patch_body)
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            if updated is None:
                return jsonify({"error": "user not found"}), 404
            return jsonify(updated), 200

        target = db.get_user_by_id(target_user_id)
        if not target:
            return jsonify({"error": "user not found"}), 404
        if str(actor["id"]) != str(target["id"]):
            return jsonify({"error": "forbidden"}), 403
        disallowed = set(payload.keys()) - {"display_name"}
        if disallowed:
            return (
                jsonify({"error": "only display_name may be updated on your account"}),
                400,
            )
        if "display_name" not in payload:
            return jsonify({"error": "display_name is required"}), 400
        try:
            updated = db.update_user(
                target_user_id, {"display_name": payload["display_name"]}
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if updated is None:
            return jsonify({"error": "user not found"}), 404
        return jsonify(updated), 200

    @bp.patch("/users/<string:target_user_id>/password")
    def patch_user_password_route(target_user_id: str) -> Any:
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400
        new_password = payload.get("new_password")
        current_password = payload.get("current_password")
        if new_password is None or str(new_password).strip() == "":
            return jsonify({"error": "new_password is required"}), 400
        db = get_default_db()
        target = db.fetch_user_credentials_by_id(target_user_id)
        if not target:
            return jsonify({"error": "user not found"}), 404
        actor, auth_err = require_auth()
        if auth_err:
            return auth_err
        is_admin_actor = actor.get("role") == "admin"
        is_self = str(actor["id"]) == str(target["id"])
        if is_admin_actor:

            pass
        elif is_self:
            if current_password is None or str(current_password) == "":
                return jsonify({"error": "current_password is required"}), 400
            if not verify_password(
                str(current_password), str(target.get("password_hash") or "")
            ):
                return jsonify({"error": "current password is incorrect"}), 401
        else:
            return jsonify({"error": "forbidden"}), 403
        try:
            db.update_user_password(target_user_id, str(new_password))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True}), 200

    @bp.delete("/users/<string:target_user_id>")
    def deactivate_user_route(target_user_id: str) -> Any:

        admin, err = require_admin()
        if err:
            return err
        db = get_default_db()
        if str(admin["id"]) == str(target_user_id):
            return (
                jsonify({"error": "Admin cannot delete their own active account."}),
                400,
            )
        target = db.get_user_by_id(target_user_id)
        if not target:
            return jsonify({"error": "user not found"}), 404
        if (
            target.get("role") == "admin"
            and target.get("is_active", True)
            and db.count_active_admins() <= 1
        ):
            return (
                jsonify({"error": "Cannot delete the last active admin."}),
                400,
            )
        updated = db.deactivate_user(target_user_id)
        if not updated:
            return jsonify({"error": "user not found"}), 404
        return jsonify({"ok": True, "user": updated}), 200

    @bp.get("/stats")
    def stats() -> Any:
        stats_payload = get_default_db().get_stats()

        try:
            get_assistant()
            model_ok = True
        except Exception:
            model_ok = False
        stats_payload["system_health"] = {
            "model": "ok" if model_ok else "error",
            "otx": _otx_status()["status"],
            "supabase": _supabase_status()["status"],
        }
        return jsonify(stats_payload), 200

    @bp.post("/analyze")
    def analyze() -> Any:

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body required"}), 400

        features_field = payload.get("features")
        if features_field is not None and not isinstance(features_field, dict):
            return jsonify({"error": "'features' must be an object"}), 400
        if features_field is None and not payload:
            return jsonify({"error": "empty payload"}), 400

        try:
            result = process_threat(payload)
        except Exception as exc:
            return jsonify({"error": "pipeline failure", "detail": str(exc)}), 500

        return jsonify(result), 200

    return bp


def _enable_cors(app: Flask) -> None:
    origins_env = os.getenv("CORS_ORIGINS", _CORS_DEFAULT_ORIGINS)
    origins = [o.strip() for o in origins_env.split(",") if o.strip()] or ["*"]

    try:
        from flask_cors import CORS

        CORS(
            app,
            resources={r"/api/*": {"origins": origins}},
            supports_credentials=False,
        )
        return
    except Exception:
        pass

    @app.after_request
    def _add_cors_headers(response):

        origin = request.headers.get("Origin", "")
        allow = "*" if "*" in origins else (origin if origin in origins else origins[0])
        response.headers.setdefault("Access-Control-Allow-Origin", allow)
        response.headers.setdefault(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Sentinel-Token, Idempotency-Key, "
            "X-User-Email, X-User-Role",
        )
        response.headers.setdefault(
            "Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS"
        )
        return response

    @app.route("/api/<path:_any>", methods=["OPTIONS"])
    def _cors_preflight(_any: str):
        return ("", 204)


def create_app() -> Flask:
    app = Flask(__name__)
    app.register_blueprint(_make_blueprint())

    @app.get("/")
    def root() -> Any:
        return (
            jsonify(
                {
                    "service": "ai-threat-intelligence-platform",
                    "endpoints": [
                        "/api/health",
                        "/api/threats",
                        "/api/threats/<id>",
                        "/api/stats",
                        "/api/analyze",
                    ],
                }
            ),
            200,
        )

    _enable_cors(app)
    return app


__all__ = ["create_app"]
