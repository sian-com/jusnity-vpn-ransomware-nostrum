"""教材用リモートアクセス（VPN 相当）入口と社内ファイルサーバーのデモ（多層修正済み）。

架空データのみを扱い、127.0.0.1 の手元環境でだけ動かしてください。
"""
import hashlib
import logging
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

SERVICE_ID = "jusnity-remote-access-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
LOCKOUT_THRESHOLD = 5
SESSION_TTL = "8 hours"

logger = logging.getLogger("lab_app")
app = FastAPI(title="Remote Access Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)
    otp: Optional[str] = Field(default=None, max_length=12)


class FileWriteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: str = Field(max_length=20000)


@app.exception_handler(psycopg.errors.InsufficientPrivilege)
async def handle_db_privilege(_request: Request, _exc: psycopg.Error):
    # 層3：DB 側の最小権限で止まった操作は、中身を出さずに 403 で返す
    return JSONResponse(status_code=403, content={"detail": "operation_not_permitted"})


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def password_hash(password: str) -> str:
    return sha256_hex(f"lab-salt:{password}")


def record_event(username: Optional[str], event_type: str, decision: str, target_ref: str) -> None:
    """層4：接続・操作の記録。パスワード・ワンタイムコード・トークン・ファイル本文は入れない。

    拒否のときに業務側のトランザクションが巻き戻っても残るよう、別接続で即時に確定させる。
    """
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO remote_access_events (username, event_type, decision, target_ref) VALUES (%s, %s, %s, %s)",
            ((username or None) and username[:64], event_type, decision, target_ref[:160]),
        )


def deny(status: int, detail: str):
    raise HTTPException(status_code=status, detail=detail, headers={"Cache-Control": "no-store"})


def current_user(conn, authorization: Optional[str], target_ref: str) -> dict:
    token = ""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
    row = None
    if token and len(token) <= 128:
        row = conn.execute(
            """
            SELECT u.user_id, u.username, u.role, u.home_share
            FROM vpn_sessions s JOIN lab_users u ON u.user_id = s.user_id
            WHERE s.token_sha256 = %s
              AND s.created_at > now() - %s::interval
              AND u.account_status = 'active'
              AND u.is_locked = FALSE
            """,
            (sha256_hex(token), SESSION_TTL),
        ).fetchone()
    if not row:
        record_event(None, "session_check", "denied_unauthenticated", target_ref)
        deny(401, "authentication_required")
    return row


def require_share(user: dict, share: str, event_type: str, target_ref: str) -> None:
    # 層2：VPN のセッションで届くのは本人の担当共有だけ
    if share != user["home_share"]:
        record_event(user["username"], event_type, "denied_out_of_scope", target_ref)
        deny(403, "forbidden")


def require_admin(user: dict, action: str) -> None:
    # 層2：管理操作は it_admin だけ（入口の Nginx では /internal/admin/ 自体を通さない）
    if user["role"] != "it_admin":
        record_event(user["username"], "admin_op", "denied_role", f"admin:{action}")
        deny(403, "forbidden")


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_files").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "files_seeded": n}


@app.post("/vpn/login")
def vpn_login(body: LoginIn):
    # 層1：パスワード＋ワンタイムコード、有効なアカウントだけ、連続失敗でロック。拒否の理由は相手に返さない
    with get_conn() as conn:
        user = conn.execute(
            """
            SELECT user_id, username, role, home_share, password_sha256, mfa_code,
                   account_status, failed_attempts, is_locked
            FROM lab_users WHERE username = %s
            FOR UPDATE
            """,
            (body.username,),
        ).fetchone()
        reason = None
        if not user:
            reason = "denied_bad_credentials"
        elif user["account_status"] != "active":
            reason = "denied_account_disabled"
        elif user["is_locked"]:
            reason = "denied_locked"
        elif not secrets.compare_digest(user["password_sha256"], password_hash(body.password)):
            reason = "denied_bad_credentials"
        elif not body.otp or not secrets.compare_digest(user["mfa_code"], body.otp):
            reason = "denied_mfa"

        if reason in ("denied_bad_credentials", "denied_mfa") and user:
            conn.execute(
                """
                UPDATE lab_users
                SET failed_attempts = failed_attempts + 1,
                    is_locked = (failed_attempts + 1 >= %s)
                WHERE user_id = %s
                """,
                (LOCKOUT_THRESHOLD, user["user_id"]),
            )
        if reason:
            conn.commit()
            record_event(body.username, "vpn_login", reason, "gateway")
            deny(401, "authentication_failed")

        conn.execute("UPDATE lab_users SET failed_attempts = 0 WHERE user_id = %s", (user["user_id"],))
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO vpn_sessions (token_sha256, user_id) VALUES (%s, %s)",
            (sha256_hex(token), user["user_id"]),
        )
    record_event(user["username"], "vpn_login", "allowed", "gateway")
    return JSONResponse(
        {"session_token": token, "username": user["username"], "role": user["role"], "home_share": user["home_share"]},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/internal/files")
def list_files(share: str = Query(max_length=32), authorization: Optional[str] = Header(default=None)):
    target = f"share:{share[:32]}"
    with get_conn() as conn:
        user = current_user(conn, authorization, target)
        require_share(user, share, "file_list", target)
        rows = conn.execute(
            "SELECT file_id, share, path FROM lab_files WHERE share = %s ORDER BY file_id", (share,)
        ).fetchall()
    record_event(user["username"], "file_list", "allowed", target)
    return {"share": share, "items": rows}


def load_file_meta(conn, file_id: int) -> Optional[dict]:
    return conn.execute("SELECT file_id, share FROM lab_files WHERE file_id = %s", (file_id,)).fetchone()


@app.get("/internal/files/{file_id}")
def read_file(file_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"file:{file_id}"
    with get_conn() as conn:
        user = current_user(conn, authorization, target)
        meta = load_file_meta(conn, file_id)
        # 存在しないファイルも範囲外と同じ 403 にして、ほかの共有の中身を探れないようにする
        require_share(user, meta["share"] if meta else "", "file_read", target)
        row = conn.execute(
            "SELECT file_id, share, path, content FROM lab_files WHERE file_id = %s", (file_id,)
        ).fetchone()
    record_event(user["username"], "file_read", "allowed", target)
    return row


@app.put("/internal/files/{file_id}")
def write_file(file_id: int, body: FileWriteIn, authorization: Optional[str] = Header(default=None)):
    target = f"file:{file_id}"
    with get_conn() as conn:
        user = current_user(conn, authorization, target)
        meta = load_file_meta(conn, file_id)
        require_share(user, meta["share"] if meta else "", "file_write", target)
        conn.execute(
            "UPDATE lab_files SET content = %s, updated_at = now() WHERE file_id = %s", (body.content, file_id)
        )
    record_event(user["username"], "file_write", "allowed", target)
    return {"file_id": file_id, "updated": True}


@app.post("/internal/admin/bulk-rewrite")
def admin_bulk_rewrite(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        user = current_user(conn, authorization, "admin:bulk_rewrite")
        require_admin(user, "bulk_rewrite")
        cur = conn.execute(
            "UPDATE lab_files SET content = 'LAB-ENCRYPTED::' || encode(sha256(convert_to(content, 'UTF8')), 'hex'), "
            "updated_at = now() WHERE content NOT LIKE 'LAB-ENCRYPTED::%%'"
        )
        n = cur.rowcount
    record_event(user["username"], "admin_op", "allowed", "admin:bulk_rewrite")
    return {"rewritten": n}


@app.get("/internal/admin/backups")
def admin_list_backups(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        user = current_user(conn, authorization, "admin:backups_list")
        require_admin(user, "backups_list")
        rows = conn.execute("SELECT backup_id, file_id, content_sha256 FROM lab_backups ORDER BY backup_id").fetchall()
    record_event(user["username"], "admin_op", "allowed", "admin:backups_list")
    return {"count": len(rows), "items": rows}


@app.delete("/internal/admin/backups")
def admin_delete_backups(authorization: Optional[str] = Header(default=None)):
    # 管理者でも消せない。DB ロールに DELETE 権限が無いので 42501 で止まり、403 を返す
    with get_conn() as conn:
        user = current_user(conn, authorization, "admin:backups_delete")
        require_admin(user, "backups_delete")
        try:
            conn.execute("DELETE FROM lab_backups")
        except psycopg.errors.InsufficientPrivilege:
            conn.rollback()
            record_event(user["username"], "admin_op", "denied_db_privilege", "admin:backups_delete")
            raise
    record_event(user["username"], "admin_op", "allowed", "admin:backups_delete")
    return {"deleted": "all"}
