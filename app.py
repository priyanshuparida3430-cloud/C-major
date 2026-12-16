import os
import sqlite3
import secrets
import time
from flask import Flask, request, jsonify, Response
from flask_cors import CORS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("LEVI_DB_PATH", os.path.join(BASE_DIR, "levi_panel.db"))
INDEX_HTML_PATH = os.environ.get("LEVI_INDEX_HTML", os.path.join(BASE_DIR, "index.html"))
ADMIN_HTML_PATH = os.environ.get("LEVI_ADMIN_HTML", os.path.join(BASE_DIR, "admin.html"))

ADMIN_USER = os.environ.get("LEVI_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("LEVI_ADMIN_PASS", "levi@admin")
DAY_MS = 24 * 60 * 60 * 1000

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=False)


@app.after_request
def add_cors_headers(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    resp.headers["Access-Control-Max-Age"] = "86400"
    return resp


@app.route("/<path:any_path>", methods=["OPTIONS"])
@app.route("/", methods=["OPTIONS"])
def options_handler(any_path=""):
    return Response("", status=204)

ADMIN_TOKENS = set()
USER_TOKENS = {}  # token -> {"user_id": ..., "session_id": ...}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            logged_in_once INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'never_logged_in',
            is_working INTEGER NOT NULL DEFAULT 0,
            last_active INTEGER NOT NULL DEFAULT 0,
            activity TEXT NOT NULL DEFAULT 'Offline',
            expires_at INTEGER NOT NULL
        )
        """
    )
    cur.execute("PRAGMA table_info(users)")
    cols = {r["name"] for r in cur.fetchall()}
    if "is_working" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN is_working INTEGER NOT NULL DEFAULT 0")
    if "last_active" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN last_active INTEGER NOT NULL DEFAULT 0")
    if "activity" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN activity TEXT NOT NULL DEFAULT 'Offline'")

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            device TEXT NOT NULL,
            ip TEXT NOT NULL,
            last_active INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS firebases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            url TEXT NOT NULL,
            visible_to_user INTEGER NOT NULL DEFAULT 1,
            UNIQUE(user_id, url),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        """
    )
    conn.commit()
    conn.close()


def candidate_usernames(raw_u):
    s = str(raw_u or "").strip()
    if not s:
        return []
    stripped = s.lstrip("@").strip()
    variants = {
        s,
        s.lower(),
        s.upper(),
        stripped,
        stripped.lower(),
        stripped.upper(),
        "@" + stripped,
        "@" + stripped.lower(),
        "@" + stripped.upper(),
        "@@" + stripped,
        "@@" + stripped.lower(),
        "@@" + stripped.upper(),
    }
    return [v for v in variants if v]


def find_user_by_username(cur, raw_u):
    variants = candidate_usernames(raw_u)
    if not variants:
        return None
    placeholders = ",".join(["LOWER(?)"] * len(variants))
    cur.execute(f"SELECT * FROM users WHERE LOWER(username) IN ({placeholders}) LIMIT 1", variants)
    return cur.fetchone()


def serialize_users(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users ORDER BY rowid DESC")
    user_rows = cur.fetchall()
    result = []
    for u in user_rows:
        uid = u["id"]
        cur.execute(
            "SELECT id, device, ip, last_active FROM sessions WHERE user_id = ? ORDER BY last_active DESC",
            (uid,),
        )
        sess_rows = [
            {
                "id": s["id"],
                "device": s["device"],
                "ip": s["ip"],
                "lastActive": int(s["last_active"]),
            }
            for s in cur.fetchall()
        ]
        cur.execute(
            "SELECT url, visible_to_user FROM firebases WHERE user_id = ? ORDER BY id DESC",
            (uid,),
        )
        fb_rows = [
            {
                "url": f["url"],
                "visibleToUser": bool(f["visible_to_user"]),
            }
            for f in cur.fetchall()
        ]
        row_keys = u.keys()
        result.append(
            {
                "id": uid,
                "username": u["username"],
                "password": u["password"],
                "loggedInOnce": bool(u["logged_in_once"]),
                "status": u["status"],
                "isWorking": bool(u["is_working"]) if "is_working" in row_keys else False,
                "lastActive": int(u["last_active"]) if "last_active" in row_keys else 0,
                "activity": u["activity"] if "activity" in row_keys else "Offline",
                "expiresAt": int(u["expires_at"]),
                "sessions": sess_rows,
                "firebases": fb_rows,
            }
        )
    return result


def get_bearer_token():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return ""


def require_admin():
    tok = get_bearer_token()
    return tok in ADMIN_TOKENS


def prune_session_if_invalid(conn, tok):
    info = USER_TOKENS.get(tok)
    if not info:
        return None, "Invalid or logged-out session"
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (info["user_id"],))
    u = cur.fetchone()
    if not u:
        USER_TOKENS.pop(tok, None)
        return None, "User no longer exists"
    cur.execute(
        "SELECT id FROM sessions WHERE id = ? AND user_id = ?",
        (info["session_id"], u["id"]),
    )
    s = cur.fetchone()
    if not s or u["status"] == "logged_out":
        USER_TOKENS.pop(tok, None)
        return None, "Session logged out by admin"
    now_ms = int(time.time() * 1000)
    if int(u["expires_at"]) <= now_ms:
        return None, "Validity expired"
    return u, None


def _resolve_html(configured_path, filename):
    candidates = [
        configured_path,
        os.path.join(BASE_DIR, filename),
        os.path.join(os.getcwd(), filename),
        os.path.join("/opt/render/project/src", filename),
        os.path.join(BASE_DIR, "..", filename),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return os.path.abspath(p)
    return configured_path


def _serve_html_file(path, fallback_title="LEVI"):
    fname = os.path.basename(path) if path else "index.html"
    resolved = _resolve_html(path, fname)
    if resolved and os.path.isfile(resolved):
        with open(resolved, "r", encoding="utf-8", errors="replace") as f:
            return Response(f.read(), mimetype="text/html; charset=utf-8")
    return Response(
        f"<!doctype html><html><head><title>{fallback_title}</title></head><body style=\"background:#090d1e;color:#f8fafc;font-family:sans-serif;padding:24px\"><h3>{fallback_title}</h3><p>Place HTML file at: {resolved}</p></body></html>",
        mimetype="text/html; charset=utf-8",
    )


@app.route("/", methods=["GET"])
@app.route("/index.html", methods=["GET"])
def serve_index():
    return _serve_html_file(INDEX_HTML_PATH, "LEVI · Firebase Console")


@app.route("/admin", methods=["GET"])
@app.route("/admin.html", methods=["GET"])
def serve_admin():
    return _serve_html_file(ADMIN_HTML_PATH, "LEVI · Admin Console")


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "service": "levi-panel-backend"})


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    uname = str(data.get("username", "")).strip()
    pwd = str(data.get("password", ""))
    if uname == ADMIN_USER and pwd == ADMIN_PASS:
        tok = secrets.token_hex(24)
        ADMIN_TOKENS.add(tok)
        return jsonify({"ok": True, "token": tok})
    return jsonify({"ok": False, "error": "Invalid admin credentials"}), 401


@app.route("/api/admin/users", methods=["GET", "POST"])
def admin_users():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    try:
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            uname = str(data.get("username", "")).strip()
            pwd = str(data.get("password", "")).strip()
            days = int(data.get("days", 30))
            if not uname or not pwd or days < 1:
                return jsonify({"ok": False, "error": "Invalid username, password, or days"}), 400
            cur = conn.cursor()
            if find_user_by_username(cur, uname):
                return jsonify({"ok": False, "error": "Username already exists"}), 409
            uid = "usr_" + secrets.token_hex(6)
            expires_at = int(time.time() * 1000) + days * DAY_MS
            cur.execute(
                "INSERT INTO users (id, username, password, logged_in_once, status, is_working, last_active, activity, expires_at) VALUES (?, ?, ?, 0, \'never_logged_in\', 0, 0, \'Offline\', ?)",
                (uid, uname, pwd, expires_at),
            )
            conn.commit()
        return jsonify({"ok": True, "users": serialize_users(conn)})
    finally:
        conn.close()


@app.route("/api/admin/users/<user_id>/password", methods=["POST"])
def admin_change_password(user_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    next_pwd = str(data.get("password", "")).strip()
    if not next_pwd:
        return jsonify({"ok": False, "error": "Password cannot be empty"}), 400
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE id = ?", (user_id,))
        if not cur.fetchone():
            return jsonify({"ok": False, "error": "User not found"}), 404
        cur.execute("UPDATE users SET password = ? WHERE id = ?", (next_pwd, user_id))
        conn.commit()
        return jsonify({"ok": True, "users": serialize_users(conn)})
    finally:
        conn.close()


@app.route("/api/admin/users/<user_id>/days", methods=["POST"])
def admin_user_days(user_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    delta_days = int(data.get("deltaDays", 0))
    if delta_days == 0:
        return jsonify({"ok": False, "error": "deltaDays cannot be 0"}), 400
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        u = cur.fetchone()
        if not u:
            return jsonify({"ok": False, "error": "User not found"}), 404
        now_ms = int(time.time() * 1000)
        cur_exp = int(u["expires_at"])
        base_exp = max(now_ms, cur_exp) if delta_days > 0 else cur_exp
        next_exp = base_exp + delta_days * DAY_MS
        next_status = u["status"]
        if next_exp > now_ms and u["status"] == "logged_out" and int(u["logged_in_once"]):
            next_status = "active"
        cur.execute(
            "UPDATE users SET expires_at = ?, status = ? WHERE id = ?",
            (next_exp, next_status, user_id),
        )
        conn.commit()
        return jsonify({"ok": True, "users": serialize_users(conn)})
    finally:
        conn.close()


def _delete_device_session(conn, user_id, session_id=None):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    u = cur.fetchone()
    if not u:
        return None, 404
    if session_id:
        cur.execute("DELETE FROM sessions WHERE id = ? AND user_id = ?", (session_id, user_id))
        for k, v in list(USER_TOKENS.items()):
            if v.get("user_id") == user_id and v.get("session_id") == session_id:
                USER_TOKENS.pop(k, None)
    else:
        cur.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        for k, v in list(USER_TOKENS.items()):
            if v.get("user_id") == user_id:
                USER_TOKENS.pop(k, None)
    cur.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?", (user_id,))
    rem = cur.fetchone()["cnt"]
    if rem == 0:
        cur.execute(
            "UPDATE users SET status = \'logged_out\', is_working = 0, activity = \'Device removed / Offline\' WHERE id = ?",
            (user_id,),
        )
    else:
        cur.execute("UPDATE users SET status = \'active\', is_working = 1 WHERE id = ?", (user_id,))
    conn.commit()
    return serialize_users(conn), 200


@app.route("/api/admin/users/<user_id>/devices/<session_id>", methods=["DELETE"])
def admin_delete_single_device(user_id, session_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    try:
        users_data, code = _delete_device_session(conn, user_id, session_id)
        if code != 200:
            return jsonify({"ok": False, "error": "User not found"}), code
        return jsonify({"ok": True, "users": users_data})
    finally:
        conn.close()


@app.route("/api/admin/users/<user_id>/devices/delete", methods=["POST"])
def admin_delete_devices_post(user_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    session_id = data.get("sessionId")
    conn = get_db()
    try:
        users_data, code = _delete_device_session(conn, user_id, session_id)
        if code != 200:
            return jsonify({"ok": False, "error": "User not found"}), code
        return jsonify({"ok": True, "users": users_data})
    finally:
        conn.close()


@app.route("/api/admin/users/<user_id>/logout", methods=["POST"])
def admin_user_logout(user_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    session_id = data.get("sessionId")
    conn = get_db()
    try:
        users_data, code = _delete_device_session(conn, user_id, session_id)
        if code != 200:
            return jsonify({"ok": False, "error": "User not found"}), code
        return jsonify({"ok": True, "users": users_data})
    finally:
        conn.close()


@app.route("/api/admin/users/<user_id>/firebase", methods=["POST"])
def admin_user_firebase(user_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    visible = 1 if data.get("visibleToUser", True) else 0
    if not url:
        return jsonify({"ok": False, "error": "URL required"}), 400
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE id = ?", (user_id,))
        if not cur.fetchone():
            return jsonify({"ok": False, "error": "User not found"}), 404
        cur.execute(
            """
            INSERT INTO firebases (user_id, url, visible_to_user) VALUES (?, ?, ?)
            ON CONFLICT(user_id, url) DO UPDATE SET visible_to_user = excluded.visible_to_user
            """,
            (user_id, url, visible),
        )
        conn.commit()
        return jsonify({"ok": True, "users": serialize_users(conn)})
    finally:
        conn.close()


@app.route("/api/admin/gift", methods=["POST"])
def admin_gift():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    urls = [str(u or "").strip() for u in (data.get("urls") or []) if str(u or "").strip()]
    if not urls:
        return jsonify({"ok": False, "error": "No gift URLs provided"}), 400
    now_ms = int(time.time() * 1000)
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id FROM users WHERE logged_in_once = 1 AND status != \'logged_out\' AND expires_at > ?",
            (now_ms,),
        )
        active_ids = [row["id"] for row in cur.fetchall()]
        for uid in active_ids:
            for u_url in urls:
                cur.execute(
                    """
                    INSERT INTO firebases (user_id, url, visible_to_user) VALUES (?, ?, 1)
                    ON CONFLICT(user_id, url) DO UPDATE SET visible_to_user = 1
                    """,
                    (uid, u_url),
                )
        conn.commit()
        return jsonify({"ok": True, "giftedUsers": len(active_ids), "users": serialize_users(conn)})
    finally:
        conn.close()


@app.route("/api/user/login", methods=["POST"])
def user_login():
    data = request.get_json(silent=True) or {}
    uname = str(data.get("username", "")).strip()
    pwd = str(data.get("password", "")).strip()
    device = str(data.get("device", "")).strip() or "Web Browser"
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    now_ms = int(time.time() * 1000)

    conn = get_db()
    try:
        cur = conn.cursor()
        u = find_user_by_username(cur, uname)
        if not u or str(u["password"]).strip() != pwd:
            return jsonify({"ok": False, "error": "Invalid username or password"}), 401
        if int(u["expires_at"]) <= now_ms:
            return jsonify({"ok": False, "error": "Account validity has expired"}), 403

        sid = "sess_" + secrets.token_hex(6)
        cur.execute(
            "INSERT INTO sessions (id, user_id, device, ip, last_active) VALUES (?, ?, ?, ?, ?)",
            (sid, u["id"], device[:120], ip[:64], now_ms),
        )
        cur.execute(
            "UPDATE users SET logged_in_once = 1, status = \'active\', is_working = 1, last_active = ?, activity = \'Logged in & working\' WHERE id = ?",
            (now_ms, u["id"]),
        )
        cur.execute(
            "SELECT url FROM firebases WHERE user_id = ? AND visible_to_user = 1 ORDER BY id DESC",
            (u["id"],),
        )
        vis_fbs = [r["url"] for r in cur.fetchall()]
        conn.commit()

        tok = secrets.token_hex(24)
        USER_TOKENS[tok] = {"user_id": u["id"], "session_id": sid}
        return jsonify(
            {
                "ok": True,
                "token": tok,
                "username": u["username"],
                "expiresAt": int(u["expires_at"]),
                "firebases": vis_fbs,
            }
        )
    finally:
        conn.close()


@app.route("/api/user/heartbeat", methods=["POST"])
def user_heartbeat():
    tok = get_bearer_token()
    info = USER_TOKENS.get(tok)
    if not info:
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    working = 1 if data.get("working", True) else 0
    activity = str(data.get("activity", "")).strip() or (
        "Working on console" if working else "Not working / Offline"
    )
    now_ms = int(time.time() * 1000)
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE sessions SET last_active = ? WHERE id = ? AND user_id = ?",
            (now_ms, info["session_id"], info["user_id"]),
        )
        cur.execute(
            "UPDATE users SET is_working = ?, last_active = ?, activity = ? WHERE id = ?",
            (working, now_ms, activity[:80], info["user_id"]),
        )
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/user/sync", methods=["GET"])
def user_sync():
    tok = get_bearer_token()
    conn = get_db()
    try:
        u, err = prune_session_if_invalid(conn, tok)
        if err or not u:
            return jsonify({"ok": False, "error": err or "Unauthorized"}), 401
        cur = conn.cursor()
        cur.execute(
            "SELECT url FROM firebases WHERE user_id = ? AND visible_to_user = 1 ORDER BY id DESC",
            (u["id"],),
        )
        vis_fbs = [r["url"] for r in cur.fetchall()]
        return jsonify(
            {
                "ok": True,
                "username": u["username"],
                "expiresAt": int(u["expires_at"]),
                "firebases": vis_fbs,
            }
        )
    finally:
        conn.close()


@app.route("/api/user/firebase", methods=["POST"])
def user_add_firebase():
    tok = get_bearer_token()
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"ok": False, "error": "URL required"}), 400
    now_ms = int(time.time() * 1000)
    conn = get_db()
    try:
        u, err = prune_session_if_invalid(conn, tok)
        if err or not u:
            return jsonify({"ok": False, "error": err or "Unauthorized"}), 401
        cur = conn.cursor()
        cur.execute(
            "UPDATE sessions SET last_active = ? WHERE id = ?",
            (now_ms, USER_TOKENS[tok]["session_id"]),
        )
        cur.execute(
            "UPDATE users SET is_working = 1, last_active = ?, activity = \'Adding Firebase URL\' WHERE id = ?",
            (now_ms, u["id"]),
        )
        cur.execute(
            """
            INSERT INTO firebases (user_id, url, visible_to_user) VALUES (?, ?, 1)
            ON CONFLICT(user_id, url) DO UPDATE SET visible_to_user = 1
            """,
            (u["id"], url),
        )
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/user/logout", methods=["POST"])
def user_logout():
    tok = get_bearer_token()
    info = USER_TOKENS.pop(tok, None)
    if info:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "DELETE FROM sessions WHERE id = ? AND user_id = ?",
                (info["session_id"], info["user_id"]),
            )
            cur.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?", (info["user_id"],))
            rem = cur.fetchone()["cnt"]
            if rem == 0:
                cur.execute(
                    "UPDATE users SET status = \'logged_out\', is_working = 0, activity = \'Offline\' WHERE id = ?",
                    (info["user_id"],),
                )
            conn.commit()
        finally:
            conn.close()
    return jsonify({"ok": True})


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
