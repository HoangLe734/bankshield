"""DELIBERATELY VULNERABLE mini bank. Lab use only, binds to 127.0.0.1."""
import sqlite3, subprocess
from flask import Flask, request, session, jsonify
from common import db_path

app = Flask(__name__)
app.secret_key = "dev"          # weak, hard-coded secret (bad on purpose)
DB = db_path("vuln.db")

def run(sql, params=(), write=False):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in con.execute(sql, params).fetchall()]
        if write:
            con.commit()
        return rows
    finally:
        con.close()

@app.get("/health")
def health():
    return "ok"

@app.post("/login")
def login():
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    sql = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"      # VULN: SQL injection
    try:
        rows = run(sql)
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500                           # VULN: verbose error
    if rows:
        session["user"] = rows[0]["username"]
        return jsonify(ok=True, user=rows[0]["username"], role=rows[0]["role"])
    return jsonify(ok=False, error="bad credentials"), 401                    # VULN: no rate limit / lockout

@app.get("/search")
def search():
    if "user" not in session:
        return jsonify(ok=False), 401
    term = request.args.get("q", "")
    sql = f"SELECT id,sender,receiver,amount,memo FROM transactions WHERE memo LIKE '%{term}%'"   # VULN
    try:
        return jsonify(run(sql))
    except Exception as e:
        return jsonify(error=str(e)), 500

@app.post("/transfer")
def transfer():
    if "user" not in session:
        return jsonify(ok=False), 401
    run("INSERT INTO transactions(sender,receiver,amount,memo) VALUES (?,?,?,?)",
        (session["user"], request.form.get("to", ""), float(request.form.get("amount", 0)),
         request.form.get("memo", "")), write=True)
    return jsonify(ok=True)

@app.get("/history")
def history():
    if "user" not in session:
        return jsonify(ok=False), 401
    rows = run("SELECT * FROM transactions")
    items = "".join(f"<li>{r['sender']} -> {r['receiver']}: {r['amount']} ({r['memo']})</li>" for r in rows)  # VULN: XSS
    return f"<h1>History</h1><ul>{items}</ul>"

@app.get("/export")
def export():
    if "user" not in session:
        return jsonify(ok=False), 401
    acct = request.args.get("account", "")
    out = subprocess.run(f"echo Statement for {acct}", shell=True, capture_output=True, text=True)  # VULN: shell injection
    return out.stdout

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
