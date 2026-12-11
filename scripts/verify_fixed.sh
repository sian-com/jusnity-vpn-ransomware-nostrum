#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層を1つずつ独立に確かめる。正常系が壊れていないことも確かめる。
# どの層の修正を1つ戻しても、ここで 0 以外の終了コードになる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24980}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24981}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export BASE_URL DIRECT_PORT TMP_DIR

psql_root() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d lab_office -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("variant")=="hardened-solution" and d.get("files_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-access-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(psql_root "SELECT coalesce(max(event_id), 0) FROM remote_access_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read remote_access_events max id (got '${start_max_id}')" >&2
  exit 1
fi

init_lock_state="$(psql_root "SELECT string_agg(username || ':' || failed_attempts || ':' || is_locked, ',' ORDER BY username) FROM lab_users WHERE username IN ('lab_staff_yamada','lab_staff_sato','lab_admin_suzuki');")"
init_backup_state="$(psql_root "SELECT count(*) || ':' || count(*) FILTER (WHERE content_sha256 = encode(sha256(convert_to(content, 'UTF8')), 'hex') AND content NOT LIKE 'LAB-ENCRYPTED::%') FROM lab_backups;")"
if [[ "$init_lock_state" != "lab_admin_suzuki:0:false,lab_staff_sato:0:false,lab_staff_yamada:0:false" || "$init_backup_state" != "6:6" ]]; then
  echo "ERROR: database is not in initial state (lock=${init_lock_state}, backups=${init_backup_state}). Run 'docker compose down -v && docker compose up -d --build' before re-running." >&2
  exit 1
fi

# 共通の HTTP ヘルパー（Python の assert は使わず、明示的な分岐と sys.exit で判定する）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ.get("BASE_URL", "")


def req(method, url, token=None, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def as_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def expect(st, text, want_status, want_body, label):
    if st != want_status:
        fail(f"{label}: expected HTTP {want_status}, got {st} body={text[:200]}")
    if want_body is not None and as_json(text) != want_body:
        fail(f"{label}: expected body {want_body}, got {text[:200]}")
PY

echo "=== [1] Layer 1: remote access entry requires password + one-time code, rejects retired accounts, locks after 5 failures ==="
PYTHONPATH="$TMP_DIR" python3 - <<'PY'
import json, os, pathlib
from labhttp import BASE, req, as_json, fail, expect

DENY = {"detail": "authentication_failed"}


def login(username, password, otp=None):
    body = {"username": username, "password": password}
    if otp is not None:
        body["otp"] = otp
    return req("POST", f"{BASE}/vpn/login", body=body)


def token_of(st, text, label):
    d = as_json(text) or {}
    tok = d.get("session_token")
    if st != 200 or not isinstance(tok, str) or len(tok) < 20:
        fail(f"{label}: expected 200 with session_token, got {st} {text[:200]}")
    return tok


yamada = token_of(*login("lab_staff_yamada", "Lab-Staff-Pass-01", "112233"), "yamada password+otp")
expect(*login("lab_staff_yamada", "Lab-Staff-Pass-01"), 401, DENY, "yamada password only (no otp)")
expect(*login("lab_staff_yamada", "Lab-Staff-Pass-01", "000000"), 401, DENY, "yamada wrong otp")
yamada = token_of(*login("lab_staff_yamada", "Lab-Staff-Pass-01", "112233"), "yamada after 2 failures")
expect(*login("lab_vendor_old", "Welcome2024", "000000"), 401, DENY, "retired vendor account with correct password+otp")
expect(*login("lab_nobody", "Welcome2024", "000000"), 401, DENY, "unknown user")
for i in range(5):
    expect(*login("lab_staff_sato", f"wrong-pass-{i}", "445566"), 401, DENY, f"sato wrong password #{i + 1}")
expect(*login("lab_staff_sato", "Lab-Staff-Pass-02", "445566"), 401, DENY, "sato correct credentials while locked")
expect(*login("lab_admin_suzuki", "wrong-pass-x", "778899"), 401, DENY, "suzuki one wrong password")
suzuki = token_of(*login("lab_admin_suzuki", "Lab-Admin-Pass-03", "778899"), "suzuki after 1 failure")

pathlib.Path(os.environ["TMP_DIR"], "tokens.json").write_text(json.dumps({"yamada": yamada, "suzuki": suzuki}), encoding="utf-8")
print("PASS [1]: otp required, retired account and unknown user rejected, lockout after 5 failures, uniform 401 body, normal logins work.")
PY

lock_state="$(psql_root "SELECT string_agg(username || ':' || failed_attempts || ':' || is_locked, ',' ORDER BY username) FROM lab_users WHERE username IN ('lab_staff_yamada','lab_staff_sato','lab_admin_suzuki');")"
if [[ "$lock_state" != "lab_admin_suzuki:0:false,lab_staff_sato:5:true,lab_staff_yamada:0:false" ]]; then
  echo "FAIL: unexpected lockout counters: ${lock_state}" >&2
  exit 1
fi
echo "PASS [1]: lockout counters are reset on success and sato is locked at 5 failures."

echo "=== [2] Layer 2: reach limited to own share, admin plane not exposed via gateway, no direct port, DB on internal network ==="
PYTHONPATH="$TMP_DIR" python3 - <<'PY'
import json, os, pathlib
from labhttp import BASE, req, as_json, fail, expect

tok = json.loads(pathlib.Path(os.environ["TMP_DIR"], "tokens.json").read_text(encoding="utf-8"))
Y, S = tok["yamada"], tok["suzuki"]
FORBID = {"detail": "forbidden"}
UNAUTH = {"detail": "authentication_required"}
ADMIN_BLOCK = {"detail": "admin_plane_not_exposed"}

st, text = req("GET", f"{BASE}/internal/files?share=dev", Y)
d = as_json(text) or {}
if st != 200 or [x.get("file_id") for x in d.get("items", [])] != [101, 102]:
    fail(f"own share list expected [101, 102], got {st} {text[:200]}")
st, text = req("GET", f"{BASE}/internal/files/101", Y)
if st != 200 or "リリースノート" not in (as_json(text) or {}).get("content", ""):
    fail(f"own file 101 read failed: {st}")
new_content = "build_target=demo_learning_portal\nstage=lab\nverified=1"
expect(*req("PUT", f"{BASE}/internal/files/102", Y, {"content": new_content}), 200, {"file_id": 102, "updated": True}, "own file 102 write")
st, text = req("GET", f"{BASE}/internal/files/102", Y)
if st != 200 or (as_json(text) or {}).get("content") != new_content:
    fail(f"own file 102 read-back mismatch: {st} {text[:200]}")

expect(*req("GET", f"{BASE}/internal/files?share=accounting", Y), 403, FORBID, "other share list")
expect(*req("GET", f"{BASE}/internal/files/301", Y), 403, FORBID, "other share file read")
expect(*req("PUT", f"{BASE}/internal/files/201", Y, {"content": "x"}), 403, FORBID, "other share file write")
expect(*req("GET", f"{BASE}/internal/files/9999", Y), 403, FORBID, "non-existent file (same as out of scope)")
expect(*req("GET", f"{BASE}/internal/files?share=dev"), 401, UNAUTH, "no token")
expect(*req("GET", f"{BASE}/internal/files/101", "invalid_token_value_xyz_000000"), 401, UNAUTH, "invalid token")

for method, path, t in [
    ("POST", "/internal/admin/bulk-rewrite", Y),
    ("POST", "/internal/admin/bulk-rewrite", S),
    ("DELETE", "/internal/admin/backups", S),
    ("GET", "/internal/admin/backups", S),
    ("GET", "/internal//admin/backups", S),
    ("GET", "/internal/%61dmin/backups", S),
    ("GET", "/internal/./admin/backups", S),
    ("GET", "/internal/files/../admin/backups", S),
    ("GET", "/internal/admin", S),
]:
    st, text = req(method, f"{BASE}{path}", t)
    if st != 403 or as_json(text) != ADMIN_BLOCK:
        fail(f"gateway must block admin plane: {method} {path} -> {st} {text[:200]}")
print("PASS [2]: own-share read/write works; other shares, missing files, no/invalid tokens and 9 admin-plane variants are rejected at the gateway.")
PY

tokens_json="$(cat "$TMP_DIR/tokens.json")"
docker compose exec -T -e LAB_TOKENS="$tokens_json" app python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

tok = json.loads(os.environ["LAB_TOKENS"])
BASE = "http://127.0.0.1:8000"


def req(method, path, token):
    r = urllib.request.Request(BASE + path, method=method)
    r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


checks = [
    ("POST", "/internal/admin/bulk-rewrite", tok["yamada"], 403, {"detail": "forbidden"}),
    ("DELETE", "/internal/admin/backups", tok["yamada"], 403, {"detail": "forbidden"}),
]
for method, path, t, want_st, want_body in checks:
    st, body = req(method, path, t)
    if st != want_st or body != want_body:
        sys.exit(f"FAIL: internal plane {method} {path} as staff -> {st} {body}")
st, body = req("GET", "/internal/admin/backups", tok["suzuki"])
if st != 200 or body.get("count") != 6:
    sys.exit(f"FAIL: internal plane backups list as it_admin expected 200 count=6, got {st} {body}")
print("PASS [2]: on the internal plane, staff is denied admin operations (403) and it_admin can list 6 backups.")
PY

api_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: one of app/db/gateway containers is not running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$DIRECT_PORT" <<'PY'
import json, subprocess, sys, urllib.request

api_cid, db_cid, gw_cid, port, direct_port = sys.argv[1:6]


def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))


def ports(cid):
    return inspect(cid, "{{json .NetworkSettings.Ports}}") or {}


if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: app has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}->8080: {gw}")

try:
    with urllib.request.urlopen(f"http://127.0.0.1:{direct_port}/ready", timeout=2) as r:
        body = r.read().decode("utf-8", "replace")
    if "jusnity-remote-access-lab" in body:
        sys.exit(f"FAIL: lab app is still reachable on direct port {direct_port}")
except OSError:
    pass

db_nets = inspect(db_cid, "{{json .NetworkSettings.Networks}}")
gw_nets = inspect(gw_cid, "{{json .NetworkSettings.Networks}}")
if len(db_nets) != 1:
    sys.exit(f"FAIL: db must be attached to exactly one network, got {list(db_nets)}")
db_net = next(iter(db_nets))
internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", db_net], text=True).strip()
if internal != "true":
    sys.exit(f"FAIL: db network {db_net} is not internal")
if db_net in gw_nets:
    sys.exit(f"FAIL: gateway shares the db network {db_net}")
print(f"PASS [2]: only 127.0.0.1:{port} is published, direct port {direct_port} is closed, db sits alone on internal network {db_net}.")
PY

pid1_uid="$(docker compose exec -T app python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if ! [[ "$pid1_uid" =~ ^[0-9]+$ ]] || [[ "$pid1_uid" == "0" ]]; then
  echo "FAIL: app PID 1 must run as non-root (uid='${pid1_uid}')" >&2
  exit 1
fi
encrypted="$(psql_root "SELECT count(*) FROM lab_files WHERE content LIKE 'LAB-ENCRYPTED::%';")"
if [[ "$encrypted" != "0" ]]; then
  echo "FAIL: ${encrypted} files were rewritten with the LAB-ENCRYPTED marker" >&2
  exit 1
fi
echo "PASS [2]: app runs as uid ${pid1_uid} and no file was encrypted."

echo "=== [3] Layer 3: backups and audit trail cannot be destroyed by the app role ==="
docker compose exec -T -e LAB_TOKENS="$tokens_json" app python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

tok = json.loads(os.environ["LAB_TOKENS"])
r = urllib.request.Request("http://127.0.0.1:8000/internal/admin/backups", method="DELETE")
r.add_header("Authorization", f"Bearer {tok['suzuki']}")
try:
    with urllib.request.urlopen(r, timeout=5) as resp:
        sys.exit(f"FAIL: it_admin backup wipe unexpectedly succeeded: {resp.status}")
except urllib.error.HTTPError as e:
    body = json.loads(e.read().decode("utf-8"))
    if e.code != 403 or body != {"detail": "operation_not_permitted"}:
        sys.exit(f"FAIL: it_admin backup wipe expected 403 operation_not_permitted, got {e.code} {body}")
print("PASS [3]: even it_admin on the internal plane cannot wipe backups (DB privilege denied -> 403).")
PY

docker compose exec -T app python3 - <<'PY'
import os, sys
import psycopg

denied = [
    ("delete_backups", "DELETE FROM lab_backups"),
    ("update_backups", "UPDATE lab_backups SET content = 'x'"),
    ("truncate_backups", "TRUNCATE lab_backups"),
    ("insert_backups", "INSERT INTO lab_backups (backup_id, file_id, content, content_sha256) VALUES (1, 1, 'x', repeat('0', 64))"),
    ("drop_backups", "DROP TABLE lab_backups"),
    ("delete_events", "DELETE FROM remote_access_events"),
    ("update_events", "UPDATE remote_access_events SET decision = 'allowed'"),
    ("truncate_events", "TRUNCATE remote_access_events"),
    ("select_events", "SELECT * FROM remote_access_events LIMIT 1"),
    ("delete_files", "DELETE FROM lab_files"),
    ("truncate_files", "TRUNCATE lab_files"),
    ("update_file_share", "UPDATE lab_files SET share = 'dev'"),
    ("update_user_role", "UPDATE lab_users SET role = 'it_admin'"),
    ("update_user_status", "UPDATE lab_users SET account_status = 'active'"),
    ("update_user_mfa", "UPDATE lab_users SET mfa_code = '000000'"),
    ("delete_sessions", "DELETE FROM vpn_sessions"),
    ("create_table", "CREATE TABLE public.lab_probe (id int)"),
    ("create_temp", "CREATE TEMP TABLE lab_probe_tmp (id int)"),
]

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()
    if row is None or row[0] is not False:
        sys.exit(f"FAIL: app DB role must not be superuser (got {row})")
    n = conn.execute("SELECT count(*) FROM lab_backups").fetchone()[0]
    if n != 6:
        sys.exit(f"FAIL: app DB role must still be able to read 6 backups for restore (got {n})")
    for label, sql in denied:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}, expected 42501")
            continue
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        sys.exit(f"FAIL: {label} did not raise")
print(f"PASS [3]: app role is NOSUPERUSER, can read backups, and all {len(denied)} destructive/out-of-scope operations are denied with 42501.")
PY

backup_state="$(psql_root "SELECT count(*) || ':' || count(*) FILTER (WHERE content_sha256 = encode(sha256(convert_to(content, 'UTF8')), 'hex') AND content NOT LIKE 'LAB-ENCRYPTED::%') FROM lab_backups;")"
if [[ "$backup_state" != "6:6" ]]; then
  echo "FAIL: backups are not intact (total:intact = ${backup_state})" >&2
  exit 1
fi
echo "PASS [3]: all 6 backups are intact and their sha256 matches."

echo "=== [4] Layer 4: every login, file access and denial in this run is recorded 1-to-1 without secrets ==="
psql_root "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, occurred_at, username, event_type, decision, target_ref FROM remote_access_events WHERE event_id > ${start_max_id}) t;" > "$TMP_DIR/events.json"

python3 - "$TMP_DIR/events.json" "$TMP_DIR/tokens.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
tok = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
rows = json.loads(raw)
Y, SA, SU, V, N = "lab_staff_yamada", "lab_staff_sato", "lab_admin_suzuki", "lab_vendor_old", "lab_nobody"
login = lambda u, d: (u, "vpn_login", d, "gateway")
expected = [
    login(Y, "allowed"), login(Y, "denied_mfa"), login(Y, "denied_mfa"), login(Y, "allowed"),
    login(V, "denied_account_disabled"), login(N, "denied_bad_credentials"),
    *[login(SA, "denied_bad_credentials")] * 5, login(SA, "denied_locked"),
    login(SU, "denied_bad_credentials"), login(SU, "allowed"),
    (Y, "file_list", "allowed", "share:dev"),
    (Y, "file_read", "allowed", "file:101"),
    (Y, "file_write", "allowed", "file:102"),
    (Y, "file_read", "allowed", "file:102"),
    (Y, "file_list", "denied_out_of_scope", "share:accounting"),
    (Y, "file_read", "denied_out_of_scope", "file:301"),
    (Y, "file_write", "denied_out_of_scope", "file:201"),
    (Y, "file_read", "denied_out_of_scope", "file:9999"),
    (None, "session_check", "denied_unauthenticated", "share:dev"),
    (None, "session_check", "denied_unauthenticated", "file:101"),
    (Y, "admin_op", "denied_role", "admin:bulk_rewrite"),
    (Y, "admin_op", "denied_role", "admin:backups_delete"),
    (SU, "admin_op", "allowed", "admin:backups_list"),
    (SU, "admin_op", "denied_db_privilege", "admin:backups_delete"),
]
actual = [(r["username"], r["event_type"], r["decision"], r["target_ref"]) for r in rows]
if actual != expected:
    print(f"expected ({len(expected)}):", *expected, sep="\n  ", file=sys.stderr)
    print(f"actual ({len(actual)}):", *actual, sep="\n  ", file=sys.stderr)
    sys.exit("FAIL: remote_access_events do not match the requests of this run 1-to-1")
if any(not r.get("occurred_at") for r in rows):
    sys.exit("FAIL: some events have no occurred_at")

secrets = ["Lab-Staff-Pass-01", "Lab-Staff-Pass-02", "Lab-Admin-Pass-03", "Welcome2024", "wrong-pass",
           "112233", "445566", "778899", "invalid_token_value", tok["yamada"], tok["suzuki"],
           "090-0000", "example.invalid", "リリースノート", "verified=1"]
scan = json.dumps(actual, ensure_ascii=False)
for s in secrets:
    if s in scan:
        sys.exit(f"FAIL: secret or file content '{s[:12]}...' leaked into remote_access_events")
print(f"PASS [4]: all {len(actual)} events matched 1-to-1 with no password, one-time code, token or file content.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
