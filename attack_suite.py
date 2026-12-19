"""Starts both apps, fires 4 attack classes (5 tests) at each, prints every step and a PASS/FAIL table."""
import os, subprocess, sys, time
import requests
from common import BASE
from init_db import build
import detector

VULN, SECURE = "http://127.0.0.1:5001", "http://127.0.0.1:5002"
WORDLIST = ["123456", "password", "qwerty", "letmein", "welcome", "admin123", "iloveyou", "monkey",
            "dragon", "football", "abc123", "111111", "sunshine1", "princess", "trustno1",
            "master", "login", "passw0rd", "shadow", "superman"]

def step(msg):
    print(f"      [step] {msg}")

def show(label, r, n=100):
    step(f"{label} -> HTTP {r.status_code} | {r.text.strip().replace(chr(10), ' | ')[:n]}")

def login(base, u, p):
    s = requests.Session()
    r = s.post(base + "/login", data={"username": u, "password": p}, timeout=10)
    step(f"POST /login as {u} -> HTTP {r.status_code}")
    return s if r.status_code == 200 else None

def a1_login_bypass(base):
    payload = "admin' --"
    step(f"username={payload!r} password='anything'")
    r = requests.post(base + "/login", data={"username": payload, "password": "anything"}, timeout=10)
    show("POST /login", r)
    try:
        j = r.json()
    except ValueError:
        j = {}
    return r.status_code == 200 and j.get("ok") is True and j.get("role") == "admin"

def a1_union_leak(base):
    s = login(base, "alice", "sunshine1")
    if not s:
        return False
    payload = "zzz' UNION SELECT id,username,password,balance,role FROM users --"
    step(f"GET /search?q={payload}")
    r = s.get(base + "/search", params={"q": payload}, timeout=10)
    show("GET /search", r, 160)
    return "S3cretAdm!n" in r.text

def a2_stored_xss(base):
    s = login(base, "alice", "sunshine1")
    if not s:
        return False
    payload = "<script>alert('xss')</script>"
    r = s.post(base + "/transfer", data={"to": "bob", "amount": "1", "memo": payload}, timeout=10)
    show("POST /transfer (memo=payload)", r)
    h = s.get(base + "/history", timeout=10)
    step(f"GET /history -> HTTP {h.status_code}; CSP header present: {'Content-Security-Policy' in h.headers}")
    step(f"raw <script> tag in page: {payload in h.text} | encoded form (&lt;script&gt;) in page: {'&lt;script&gt;' in h.text}")
    return payload in h.text

def a3_cmd_injection(base):
    s = login(base, "alice", "sunshine1")
    if not s:
        return False
    payload = "alice; echo INJECTED_$((6*7))"
    step(f"GET /export?account={payload}   (INJECTED_42 appears only if a shell evaluated it)")
    r = s.get(base + "/export", params={"account": payload}, timeout=10)
    show("GET /export", r)
    return "INJECTED_42" in r.text

def a4_bruteforce(base):
    found = None
    for i, pw in enumerate(WORDLIST, 1):
        r = requests.post(base + "/login", data={"username": "alice", "password": pw}, timeout=10)
        try:
            err = r.json().get("error", "")
        except ValueError:
            err = ""
        print(f"      attempt {i:02d} pw={pw!r:<12} -> HTTP {r.status_code} {err}")
        if r.status_code == 200:
            found = pw
            break
    step(f"password recovered: {found!r}" if found else "password NOT recovered")
    return found is not None

TESTS = [("SQLi: login bypass", a1_login_bypass), ("SQLi: UNION data leak", a1_union_leak),
         ("XSS: stored memo", a2_stored_xss), ("Cmd injection: export", a3_cmd_injection),
         ("Brute force: wordlist", a4_bruteforce)]

def start(script):
    return subprocess.Popen([sys.executable, os.path.join(BASE, script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def wait(url):
    for _ in range(60):
        try:
            requests.get(url + "/health", timeout=1)
            return True
        except requests.RequestException:
            time.sleep(0.2)
    return False

def main():
    print("=== STEP 0: fresh databases and log ===")
    build("vuln.db", False)
    build("secure.db", True)
    log = os.path.join(BASE, "security.log")
    if os.path.exists(log):
        os.remove(log)
    procs = [start("vuln_app.py"), start("secure_app.py")]
    try:
        if not (wait(VULN) and wait(SECURE)):
            print("servers failed to start (is port 5001/5002 in use?)")
            return
        print("  both servers are up: vulnerable :5001, hardened :5002\n")
        results = []
        for name, fn in TESTS:
            print(f"=== ATTACK: {name} ===")
            print("    -> against VULNERABLE app")
            v = fn(VULN)
            print(f"    result: {'EXPLOITED' if v else 'blocked'}")
            print("    -> against HARDENED app")
            s = fn(SECURE)
            print(f"    result: {'EXPLOITED' if s else 'blocked'}\n")
            results.append((name, v, s))
        print("=== SUMMARY (PASS = vulnerable app exploited AND hardened app blocked) ===")
        print(f"  {'Attack':<26}{'Vulnerable':<14}{'Hardened':<12}Verdict")
        for name, v, s in results:
            print(f"  {name:<26}{'EXPLOITED' if v else 'blocked':<14}{'EXPLOITED' if s else 'blocked':<12}{'PASS' if (v and not s) else 'FAIL'}")
        detector.main()
    finally:
        for p in procs:
            p.terminate()

if __name__ == "__main__":
    main()
