# BankShield: Python Web Security Project

A mini online bank (Flask + SQLite) in two versions: a deliberately vulnerable app and a hardened app.
Covers 4 attacks: SQL injection, cross-site scripting, command injection, brute force.
**For lab use only. The vulnerable app binds to 127.0.0.1.**

## Run (Linux or WSL, Python 3.9+)
    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    python attack_suite.py

`attack_suite.py` starts both apps, runs all attacks against each and prints PASS/FAIL, then runs `detector.py`.

## Files
- vuln_app.py: vulnerable app (port 5001)
- secure_app.py: hardened app, defence in depth (port 5002)
- attack_suite.py: automated attacks and summary table
- detector.py: reads security.log and raises alerts
- init_db.py, common.py: database setup and helpers
