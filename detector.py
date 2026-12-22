"""Reads security.log and raises alerts.
Novel contribution: (1) duplicate events are fingerprinted (SHA-256) and merged into one alert with a count,
(2) the log is hashed as evidence, and `python detector.py --verify` detects tampering."""
import hashlib, json, os, sys
from collections import Counter, defaultdict, deque
from common import db_path

LOG, ALERTS, HASHF = db_path("security.log"), db_path("alerts.log"), db_path("security.log.sha256")
WINDOW, THRESHOLD = 60, 5
SEV = {"HIGH": 0, "MEDIUM": 1}

def sha_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def fingerprint(*parts):
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:12]

def analyse():
    print("\n=== DETECTOR: analysing security.log ===")
    if not os.path.exists(LOG):
        print("  no log file found")
        return
    events = [json.loads(line) for line in open(LOG)]
    print(f"  [1] loaded {len(events)} events")
    print(f"  [2] event counts: {dict(Counter(e.get('event', 'MALFORMED') for e in events))}")

    groups = {}
    raw = 0
    def add(sev, kind, key, msg):
        nonlocal raw
        raw += 1
        fp = fingerprint(kind, *key)
        g = groups.setdefault(fp, {"sev": sev, "kind": kind, "msg": msg, "count": 0})
        g["count"] += 1

    recent, flagged = defaultdict(deque), set()
    for e in events:
        if e.get("event") == "LOGIN_FAILED":
            q = recent[e["ip"]]
            q.append(e["ts"])
            while q and e["ts"] - q[0] > WINDOW:
                q.popleft()
            if len(q) >= THRESHOLD and e["ip"] not in flagged:
                flagged.add(e["ip"])
                add("HIGH", "BRUTE_FORCE", (e["ip"],),
                    f"{len(q)} failed logins from {e['ip']} within {WINDOW}s (target={e.get('target')})")
        elif e.get("event") == "SUSPICIOUS_INPUT":
            add("HIGH", "INJECTION_XSS", (e["ip"], e.get("field")),
                f"pattern in field '{e.get('field')}': {str(e.get('value'))[:50]!r} from {e['ip']}")
        elif e.get("event") == "ACCOUNT_LOCKED":
            add("MEDIUM", "ACCOUNT_LOCKED", (e.get("target"),), f"account {e.get('target')} locked")
        elif e.get("event") == "RATE_LIMITED":
            add("MEDIUM", "RATE_LIMITED", (e["ip"],), f"requests from {e['ip']} were rate limited")

    alerts = sorted(groups.items(), key=lambda kv: (SEV[kv[1]["sev"]], kv[1]["kind"]))
    print(f"  [3] {raw} raw alerts merged into {len(alerts)} unique alerts "
          f"({raw - len(alerts)} duplicates suppressed by fingerprint):")
    lines = []
    for fp, g in alerts:
        line = f"{g['sev']:<6} {g['kind']:<15} [{fp}] x{g['count']}  {g['msg']}"
        lines.append(line)
        print("     !", line)

    digest = sha_file(LOG)
    print(f"  [4] evidence hash (SHA-256 of security.log): {digest}")
    with open(ALERTS, "w") as f:
        f.write("\n".join(lines) + f"\nEVIDENCE_SHA256 {digest}\n")
    with open(HASHF, "w") as f:
        f.write(digest + "\n")
    print(f"  [5] alerts written to {ALERTS}; hash saved to {HASHF}")

main = analyse   # attack_suite.py calls detector.main()

def verify():
    print("\n=== VERIFY: is the evidence unchanged? ===")
    if not (os.path.exists(LOG) and os.path.exists(HASHF)):
        print("  nothing to verify: run the detector first")
        return
    saved = open(HASHF).read().strip()
    now = sha_file(LOG)
    print(f"  saved hash  : {saved}")
    print(f"  current hash: {now}")
    print("  RESULT: " + ("OK, log unchanged since detection" if saved == now else "TAMPERED, log was modified after detection"))

if __name__ == "__main__":
    verify() if "--verify" in sys.argv else analyse()
