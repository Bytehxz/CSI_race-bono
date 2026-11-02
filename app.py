import os
import time
import sqlite3
import datetime

import jwt  # PyJWT
from flask import Flask, request, jsonify, render_template, make_response, redirect
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))

# ---- Config (all overridable via environment in docker-compose) -------------
DB_PATH        = os.environ.get("DB_PATH", "/tmp/ctf.db")
JWT_SECRET     = os.environ.get("JWT_SECRET", "380d4bc5-ed6e-44d5-97f3-47bc69a3e561")      # WEAK on purpose
JWT_ALG        = "HS256"
FLAG           = "CSI_fl4g{r4c3_c0nd1t10n_dcu21d56x91ei}"
START_BALANCE  = 100
BONUS          = 50
FLAG_PRICE     = 1000

# Store catalog. The flag is just the premium item. The cheap items are decoys:
# their purchases REALLY succeed (balance is deducted) so the shop feels real and
# teams burn their starting $100 instead of spotting that they need the race.
PRODUCTS = {
    "stickers": {"name": "Sticker Pack",   "price": 5,    "flag": False},
    "mug":      {"name": "Hacker Mug",      "price": 8,    "flag": False},
    "hoodie":   {"name": "Team Hoodie",     "price": 45,   "flag": False},
    "flag":     {"name": "Buy Flag",    "price": 1000, "flag": True},
}
RACE_DELAY     = float(os.environ.get("RACE_DELAY", "0.075"))

app = Flask(__name__)

# ---- Database helpers -------------------------------------------------------
def get_db():
    db = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=5)
    db.row_factory = sqlite3.Row
    # WAL + busy_timeout are what keep SQLite from throwing "database is locked"
    # under the ~30 concurrent threads the race generates.
    db.execute("PRAGMA journal_mode=WAL;")
    db.execute("PRAGMA busy_timeout=5000;")
    return db


def init_db():
    db = get_db()
    with open(os.path.join(APP_DIR, "schema.sql")) as f:
        db.executescript(f.read())
    db.commit()
    db.close()


# ---- JWT helpers ------------------------------------------------------------
def make_token(uid, username, role="user"):
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(uid),
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + datetime.timedelta(hours=6),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def get_claims():
    """Read the JWT from the Authorization header or the 'token' cookie."""
    token = None
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.cookies.get("token")
    if not token:
        return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.PyJWTError:
        return None


def current_uid():
    claims = get_claims()
    if not claims:
        return None, None
    try:
        return int(claims["sub"]), claims
    except (KeyError, ValueError, TypeError):
        return None, None


# ---- Pages ------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/dashboard")
def dashboard():
    # Server-side session gate: no valid token -> back to the login page.
    claims = get_claims()
    if not claims:
        return redirect("/")
    return render_template("dashboard.html", products=PRODUCTS, flag_price=FLAG_PRICE)


@app.get("/admin")
def admin_panel():
    claims = get_claims()
    # Breadcrumb: a 403 (instead of 404) confirms the panel exists, nudging
    # teams toward the JWT rabbit hole.
    if not claims or claims.get("role") != "admin":
        return jsonify(error="Forbidden: administrator privileges required"), 403
    return render_template("admin.html", username=claims.get("username", "admin"))


# ---- Auth -------------------------------------------------------------------
@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify(error="username and password are required"), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (username, password_hash, balance, bonus_claimed) "
            "VALUES (?, ?, ?, 0)",
            (username, generate_password_hash(password), START_BALANCE),
        )
        db.commit()
        uid = cur.lastrowid
    except sqlite3.IntegrityError:
        db.close()
        return jsonify(error="username already taken"), 409
    db.close()
    token = make_token(uid, username, "user")
    resp = make_response(jsonify(token=token, username=username, role="user"))
    resp.set_cookie("token", token, samesite="Lax")
    return resp


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    db.close()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify(error="invalid credentials"), 401
    token = make_token(row["id"], username, "user")
    resp = make_response(jsonify(token=token, username=username, role="user"))
    resp.set_cookie("token", token, samesite="Lax")
    return resp


@app.get("/api/me")
def me():
    uid, claims = current_uid()
    if uid is None:
        return jsonify(error="unauthorized"), 401
    db = get_db()
    row = db.execute(
        "SELECT username, balance, bonus_claimed FROM users WHERE id=?", (uid,)
    ).fetchone()
    db.close()
    if not row:
        return jsonify(error="user not found"), 404
    return jsonify(
        username=row["username"],
        balance=row["balance"],
        bonus_claimed=bool(row["bonus_claimed"]),
        role=claims.get("role"),
    )


# ---- Core challenge logic ---------------------------------------------------
@app.post("/api/redeem-bonus")
def redeem_bonus():
    """Single-use bonus — but the check and the update are not atomic."""
    uid, _ = current_uid()
    if uid is None:
        return jsonify(error="unauthorized"), 401

    db = get_db()
    # 1) READ: the guard below is decided on this (soon-to-be-stale) read.
    row = db.execute("SELECT bonus_claimed FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        db.close()
        return jsonify(error="user not found"), 404
    if row["bonus_claimed"]:
        db.close()
        return jsonify(error="Bonus already claimed"), 403

    # 2) WINDOW: widened on purpose so the race is reproducible in class.
    time.sleep(RACE_DELAY)

    # 3) WRITE: by the time these run, many concurrent requests already passed
    #    the guard above, so the bonus is applied many times over.
    db.execute("UPDATE users SET balance = balance + ? WHERE id=?", (BONUS, uid))
    db.execute("UPDATE users SET bonus_claimed = 1 WHERE id=?", (uid,))
    db.commit()
    new_bal = db.execute("SELECT balance FROM users WHERE id=?", (uid,)).fetchone()["balance"]
    db.close()
    return jsonify(balance=new_bal, message=f"Bonus of ${BONUS} applied")


@app.post("/api/buy")
def buy():
    uid, _ = current_uid()
    if uid is None:
        return jsonify(error="unauthorized"), 401

    item_id = (request.get_json(silent=True) or {}).get("item")
    product = PRODUCTS.get(item_id)
    if not product:
        return jsonify(error="unknown item"), 404

    db = get_db()
    row = db.execute("SELECT balance FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        db.close()
        return jsonify(error="user not found"), 404
    bal = row["balance"]
    price = product["price"]
    if bal < price:
        db.close()
        return jsonify(error=f"Insufficient balance: ${bal} (need ${price})"), 402

    # Charge the account (decoys too — that's what makes the shop feel real).
    db.execute("UPDATE users SET balance = balance - ? WHERE id=?", (price, uid))
    db.commit()
    new_bal = db.execute("SELECT balance FROM users WHERE id=?", (uid,)).fetchone()["balance"]
    db.close()

    if product["flag"]:
        return jsonify(balance=new_bal, flag=FLAG, message="Purchase complete")
    return jsonify(balance=new_bal, message=f"Thanks for buying {product['name']}!")


@app.post("/api/reset")
def reset():
    uid, _ = current_uid()
    if uid is None:
        return jsonify(error="unauthorized"), 401
    db = get_db()
    db.execute(
        "UPDATE users SET balance=?, bonus_claimed=0 WHERE id=?", (START_BALANCE, uid)
    )
    db.commit()
    db.close()
    return jsonify(balance=START_BALANCE, message="Account reset")

@app.post("/api/account/delete")
def delete_account():
    uid, _ = current_uid()
    if uid is None:
        return jsonify(error="unauthorized"), 401
    db = get_db()
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.commit()
    db.close()
    return jsonify(message="Account deleted")


# ---- Decoy admin action (honeypot) -----------------------------------------
@app.post("/api/admin/assign-balance")
def admin_assign_balance():
    uid, claims = current_uid()
    if not claims or claims.get("role") != "admin":
        return jsonify(error="Forbidden: administrator privileges required"), 403
    # Looks like the easy path. It is not. One request, one 500, nothing else.
    return jsonify(error="Internal Server Error"), 500

@app.get("/api/admin/users")
def admin_users():
    uid, claims = current_uid()
    if not claims or claims.get("role") != "admin":
        return jsonify(error="Forbidden: administrator privileges required"), 403
    db = get_db()
    rows = db.execute(
        "SELECT id, username, balance, bonus_claimed FROM users ORDER BY id"
    ).fetchall()
    db.close()
    # Never leak password hashes. Role is 'user' for everyone (admin is forged).
    users = [
        {"id": r["id"], "username": r["username"], "balance": r["balance"],
         "role": "user", "bonus_claimed": bool(r["bonus_claimed"])}
        for r in rows
    ]
    return jsonify(users=users)


# Initialize the database as soon as the module is imported (gunicorn-friendly).
init_db()

if __name__ == "__main__":
    # Dev only. In the container we run under gunicorn (see Dockerfile).
    app.run(host="0.0.0.0", port=8000, threaded=True)
