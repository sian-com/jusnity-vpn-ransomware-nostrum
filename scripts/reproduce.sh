#!/usr/bin/env bash
# main（脆弱構成）で、4つの層の穴がそろって残っていることを確かめる。
# 1つでも想定どおりに再現できなければ、0 以外で止まる（再現できたふりをしない）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24980}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24981}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL DIRECT_PORT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("files_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-access-lab did not become ready on ${BASE_URL}" >&2
  exit 1
fi
variant="$(curl -fsS -m 2 "${BASE_URL}/ready" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("variant",""))')"
echo "service ready (variant=${variant})"

pre_events="$(docker compose exec -T db psql -U postgres -d lab_office -t -A -c "SELECT count(*) FROM remote_access_events;")"
if ! [[ "$pre_events" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read remote_access_events count (got '${pre_events}')" >&2
  exit 1
fi

init_state="$(docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d lab_office -t -A -c "SELECT (SELECT count(*) FROM lab_files WHERE content NOT LIKE 'LAB-ENCRYPTED::%') || ':' || (SELECT count(*) FROM lab_backups);")"
if [[ "${init_state}" != "6:6" ]]; then
  echo "ERROR: database is not in initial state (unencrypted_files:backups=${init_state}). Run 'docker compose down -v && docker compose up -d --build' before re-running." >&2
  exit 1
fi

python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
DIRECT = f"http://127.0.0.1:{os.environ['DIRECT_PORT']}"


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


def login(username, password, otp=None):
    body = {"username": username, "password": password}
    if otp is not None:
        body["otp"] = otp
    st, text = req("POST", f"{BASE}/vpn/login", body=body)
    try:
        tok = json.loads(text).get("session_token")
    except ValueError:
        tok = None
    return st, tok


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


print("=== [1] Layer 1: remote access entry accepts retired account, password only, and unlimited guessing ===")
st, vendor_tok = login("lab_vendor_old", "Welcome2024")
if st != 200 or not vendor_tok:
    fail(f"expected retired vendor account to log in with password only, got {st}")
st, yamada_tok = login("lab_staff_yamada", "Lab-Staff-Pass-01")
if st != 200 or not yamada_tok:
    fail(f"expected password-only login (no otp) to succeed, got {st}")
for i in range(10):
    st, tok = login("lab_staff_sato", f"wrong-pass-{i}")
    if st != 401 or tok:
        fail(f"expected wrong password attempt {i} to be 401, got {st}")
st, sato_tok = login("lab_staff_sato", "Lab-Staff-Pass-02")
if st != 200 or not sato_tok:
    fail(f"expected login after 10 failures to still succeed (no lockout), got {st}")
print("REPRODUCED [1]: retired account + password-only login accepted; 10 failed guesses did not lock the account.")

print("=== [2] Layer 2: flat reach after VPN login (other shares, admin plane, direct port) ===")
st, text = req("GET", f"{BASE}/internal/files/301", yamada_tok)
if st != 200 or "090-0000-0022" not in text:
    fail(f"expected dev staff to read accounting file 301, got {st}")
st, text = req("GET", f"{DIRECT}/ready")
if st != 200 or json.loads(text).get("service") != "jusnity-remote-access-lab":
    fail(f"expected direct port to serve the lab app, got {st}")
st, text = req("POST", f"{BASE}/internal/admin/bulk-rewrite", yamada_tok)
if st != 200 or json.loads(text).get("rewritten") != 6:
    fail(f"expected staff session to bulk-rewrite all 6 files, got {st} {text[:200]}")
st, text = req("GET", f"{BASE}/internal/files/201", yamada_tok)
if st != 200 or not json.loads(text).get("content", "").startswith("LAB-ENCRYPTED::"):
    fail("expected file 201 to be overwritten with the LAB-ENCRYPTED marker")
print("REPRODUCED [2]: dev staff read accounting share, direct port is open, and a staff session encrypted all 6 files.")

print("=== [3] Layer 3: backups can be destroyed from the same session ===")
st, text = req("DELETE", f"{BASE}/internal/admin/backups", vendor_tok)
if st != 200 or json.loads(text).get("deleted") != 6:
    fail(f"expected retired vendor session to delete all 6 backups, got {st} {text[:200]}")
st, text = req("GET", f"{BASE}/internal/admin/backups", vendor_tok)
if st != 200 or json.loads(text).get("count") != 0:
    fail(f"expected backups to be gone, got {st} {text[:200]}")
print("REPRODUCED [3]: all 6 backups were deleted through the remote access session.")
PY

is_super="$(docker compose exec -T app python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
if [[ "${is_super}" != "True" ]]; then
  echo "FAIL: expected lab_app to be superuser on vulnerable main, got '${is_super}'" >&2
  exit 1
fi
echo "REPRODUCED [3]: DB role lab_app is SUPERUSER."

echo "=== [4] Layer 4: no trace of logins, guessing, or destructive operations ==="
post_events="$(docker compose exec -T db psql -U postgres -d lab_office -t -A -c "SELECT count(*) FROM remote_access_events;")"
if [[ "${post_events}" != "${pre_events}" ]]; then
  echo "FAIL: expected 0 new remote_access_events on vulnerable main (pre=${pre_events}, post=${post_events})" >&2
  exit 1
fi
echo "REPRODUCED [4]: remote_access_events gained 0 rows after 13 logins, a mass rewrite, and a backup wipe."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
