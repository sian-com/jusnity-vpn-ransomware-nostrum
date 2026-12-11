"""教材用リモートアクセス（VPN 相当）入口と社内ファイルサーバーのデモ。

main ブランチは意図的な脆弱構成です。架空データのみを扱い、127.0.0.1 の手元環境でだけ動かしてください。
"""
import hashlib
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-remote-access-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Remote Access Demo Portal")


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None  # 受け取るが main では使っていない


class FileWriteIn(BaseModel):
    content: str


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def password_hash(password: str) -> str:
    return sha256_hex(f"lab-salt:{password}")


def current_user(conn, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    row = conn.execute(
        """
        SELECT u.user_id, u.username, u.role, u.home_share
        FROM vpn_sessions s JOIN lab_users u ON u.user_id = s.user_id
        WHERE s.token_sha256 = %s
        """,
        (sha256_hex(token),),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_files").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "files_seeded": n}


@app.post("/vpn/login")
def vpn_login(body: LoginIn):
    # 脆弱：パスワードだけで通す（多要素認証なし）。退職・契約終了したアカウントの状態も、
    # 連続失敗の回数も見ない。成功・失敗のどちらも記録しない。
    with get_conn() as conn:
        user = conn.execute(
            "SELECT user_id, username, role, home_share, password_sha256 FROM lab_users WHERE username = %s",
            (body.username,),
        ).fetchone()
        if not user or not secrets.compare_digest(user["password_sha256"], password_hash(body.password)):
            raise HTTPException(status_code=401, detail="authentication_failed")
        token = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO vpn_sessions (token_sha256, user_id) VALUES (%s, %s)",
            (sha256_hex(token), user["user_id"]),
        )
    return {"session_token": token, "username": user["username"], "role": user["role"], "home_share": user["home_share"]}


@app.get("/internal/files")
def list_files(share: str, authorization: Optional[str] = Header(default=None)):
    # 脆弱：VPN に入れた人は、どの共有フォルダでも一覧できる（フラットな到達範囲）
    with get_conn() as conn:
        current_user(conn, authorization)
        rows = conn.execute(
            "SELECT file_id, share, path FROM lab_files WHERE share = %s ORDER BY file_id", (share,)
        ).fetchall()
    return {"share": share, "items": rows}


@app.get("/internal/files/{file_id}")
def read_file(file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_user(conn, authorization)
        row = conn.execute(
            "SELECT file_id, share, path, content FROM lab_files WHERE file_id = %s", (file_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.put("/internal/files/{file_id}")
def write_file(file_id: int, body: FileWriteIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_user(conn, authorization)
        cur = conn.execute(
            "UPDATE lab_files SET content = %s, updated_at = now() WHERE file_id = %s", (body.content, file_id)
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=404, detail="not_found")
    return {"file_id": file_id, "updated": True}


@app.post("/internal/admin/bulk-rewrite")
def admin_bulk_rewrite(authorization: Optional[str] = Header(default=None)):
    # 保守用の一括変換。脆弱：VPN のセッションがあれば誰でも呼べる（管理用の操作が VPN 側に出ている）。
    # 教材ではランサムウェアによる暗号化を、内容を目印付きのハッシュ値に置き換えることで模擬する。
    with get_conn() as conn:
        current_user(conn, authorization)
        cur = conn.execute(
            "UPDATE lab_files SET content = 'LAB-ENCRYPTED::' || encode(sha256(convert_to(content, 'UTF8')), 'hex'), "
            "updated_at = now() WHERE content NOT LIKE 'LAB-ENCRYPTED::%%'"
        )
        n = cur.rowcount
    return {"rewritten": n}


@app.get("/internal/admin/backups")
def admin_list_backups(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_user(conn, authorization)
        rows = conn.execute("SELECT backup_id, file_id, content_sha256 FROM lab_backups ORDER BY backup_id").fetchall()
    return {"count": len(rows), "items": rows}


@app.delete("/internal/admin/backups")
def admin_delete_backups(authorization: Optional[str] = Header(default=None)):
    # 脆弱：VPN のセッションがあれば誰でもバックアップを消せる。DB ロールも消せる権限を持つ。
    with get_conn() as conn:
        current_user(conn, authorization)
        cur = conn.execute("DELETE FROM lab_backups")
        n = cur.rowcount
    return {"deleted": n}
