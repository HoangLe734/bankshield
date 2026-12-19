"""HARDENED mini bank: defence in depth. Binds to 127.0.0.1."""
import json, re, secrets, sqlite3, subprocess, time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Flask, request, session, jsonify, render_template_string
from common import db_path

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)                  # L4: random secret
app.config.update(SESSION_COOKIE_HTTPONLY=True,         # L4: JS cannot read the cookie
                  SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=False)          # True behind HTTPS in production

DB = db_path("secure.db")
LOG = db_path("security.log")
ph = PasswordHasher()
DUMMY_HASH = ph.hash("dummy-password")                  # equalises timing for unknown users

USER_RE = re.compile(r"[a-z0-9_]{3,20}")                # L2: allow-lists
ACCT_RE = re.compile(r"[a-z0-9_]{3,20}")
PATTERNS = re.compile(r"""['";<>`|$]|--|\bunion\b|\bselect\b""", re.I)

RATE_LIMIT, RATE_WINDOW = 15, 60                        # L1: 15 login requests / 60 s / IP
MAX_FAILS, LOCK_SECONDS = 5, 60                         # L4: lockout
HITS, FAILS = {}, {}

# ---------- L6: security event logging ----------
def slog(event, **kw):
    rec = {"ts": time.time(), "event": event, "ip": request.remote_addr, "user": session.get("user"), **kw}
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")

# ---------- L5: least-privilege database access ----------
def ro(sql, params=()):
    """Read-only connection: even a successful injection could not modify data."""
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()

def rw(statements):
    con = sqlite3.connect(DB)
    try:
        with con:
            for sql, params in statements:
                con.execute(sql, params)
    finally:
        con.close()

def rate_limited(ip):
    now = time.time()
    hits = [t for t in HITS.get(ip, []) if now - t < RATE_WINDOW] + [now]
    HITS[ip] = hits
    return len(hits) > RATE_LIMIT

@app.after_request
def headers(resp):                                       # L1/L3: browser-side defences
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.get("/health")
def health():
    return "ok"

@app.post("/login")
def login():
    ip = request.remote_addr
    u = request.form.get("username", "")[:64]
    p = request.form.get("password", "")[:128]
    if rate_limited(ip):
        slog("RATE_LIMITED", target=u)
        return jsonify(ok=False, error="too many requests"), 429
    if not USER_RE.fullmatch(u):
        slog("SUSPICIOUS_INPUT" if PATTERNS.search(u) else "INVALID_INPUT", field="username", value=u)
        return jsonify(ok=False, error="bad credentials"), 401
    state = FAILS.setdefault(u, {"n": 0, "until": 0})
    if state["until"] > time.time():
        slog("LOCKED_OUT_ATTEMPT", target=u)
        return jsonify(ok=False, error="account temporarily locked"), 423
    rows = ro("SELECT username,password,role FROM users WHERE username=?", (u,))   # L3: parameterised
    ok = False
    try:
        ph.verify(rows[0]["password"] if rows else DUMMY_HASH, p)                  # L4: argon2
        ok = bool(rows)
    except VerifyMismatchError:
        pass
    if ok:
        state.update(n=0, until=0)
        session.clear()
        session["user"] = u
        slog("LOGIN_OK", target=u)
        return jsonify(ok=True, user=u, role=rows[0]["role"])
    state["n"] += 1
    slog("LOGIN_FAILED", target=u)
    if state["n"] >= MAX_FAILS:
        state.update(n=0, until=time.time() + LOCK_SECONDS)
        slog("ACCOUNT_LOCKED", target=u)
    return jsonify(ok=False, error="bad credentials"), 401

@app.get("/search")
def search():
    if "user" not in session:
        return jsonify(ok=False), 401
    term = request.args.get("q", "")[:50]
    if PATTERNS.search(term):
        slog("SUSPICIOUS_INPUT", field="q", value=term)
    return jsonify(ro("SELECT id,sender,receiver,amount,memo FROM transactions WHERE memo LIKE ?", (f"%{term}%",)))

@app.post("/transfer")
def transfer():
    if "user" not in session:
        return jsonify(ok=False), 401
    user, to = session["user"], request.form.get("to", "")
    memo = request.form.get("memo", "")[:140]
    try:
        amt = float(request.form.get("amount", ""))
    except ValueError:
        return jsonify(ok=False, error="bad amount"), 400
    bal = ro("SELECT balance FROM users WHERE username=?", (user,))[0]["balance"]
    if not (0 < amt <= 10000) or amt > bal or not USER_RE.fullmatch(to) or not ro("SELECT 1 FROM users WHERE username=?", (to,)):
        slog("INVALID_INPUT", field="transfer", value=f"{to}/{amt}")
        return jsonify(ok=False, error="invalid transfer"), 400
    if PATTERNS.search(memo):
        slog("SUSPICIOUS_INPUT", field="memo", value=memo)       # stored as data, encoded on output
    rw([("UPDATE users SET balance=balance-? WHERE username=?", (amt, user)),
        ("UPDATE users SET balance=balance+? WHERE username=?", (amt, to)),
        ("INSERT INTO transactions(sender,receiver,amount,memo) VALUES (?,?,?,?)", (user, to, amt, memo))])
    return jsonify(ok=True)

PAGE = "<h1>History</h1><ul>{% for r in rows %}<li>{{ r.sender }} -> {{ r.receiver }}: {{ r.amount }} ({{ r.memo }})</li>{% endfor %}</ul>"

@app.get("/history")
def history():
    if "user" not in session:
        return jsonify(ok=False), 401
    rows = ro("SELECT * FROM transactions WHERE sender=? OR receiver=?", (session["user"],) * 2)
    return render_template_string(PAGE, rows=rows)               # L3: auto-escaped output

@app.get("/export")
def export():
    if "user" not in session:
        return jsonify(ok=False), 401
    acct = request.args.get("account", "")
    if not ACCT_RE.fullmatch(acct):                               # L2: allow-list
        slog("SUSPICIOUS_INPUT" if PATTERNS.search(acct) else "INVALID_INPUT", field="account", value=acct)
        return "invalid account", 400
    out = subprocess.run(["echo", "Statement for", acct], capture_output=True, text=True,
                         shell=False, timeout=5)                  # L3: no shell
    return out.stdout

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002)
