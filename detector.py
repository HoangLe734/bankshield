"""Reads security.log and raises alerts (novel contribution: simple detection layer)."""
import json, os
from collections import Counter, defaultdict, deque
from common import db_path

LOG, ALERTS = db_path("security.log"), db_path("alerts.log")
WINDOW, THRESHOLD = 60, 5

def main():
    print("\n=== DETECTOR: analysing security.log ===")
    if not os.path.exists(LOG):
        print("  no log file found")
        return
    events = [json.loads(line) for line in open(LOG)]
    print(f"  [1] loaded {len(events)} events")
    print(f"  [2] event counts: {dict(Counter(e['event'] for e in events))}")
    alerts, recent = [], defaultdict(deque)
    flagged_ips = set()
    for e in events:
        if e["event"] == "LOGIN_FAILED":
            q = recent[e["ip"]]
            q.append(e["ts"])
            while q and e["ts"] - q[0] > WINDOW:
                q.popleft()
            if len(q) >= THRESHOLD and e["ip"] not in flagged_ips:
                flagged_ips.add(e["ip"])
                alerts.append(f"HIGH   BRUTE_FORCE suspected: {len(q)} failed logins from {e['ip']} within {WINDOW}s (target={e.get('target')})")
        elif e["event"] == "SUSPICIOUS_INPUT":
            alerts.append(f"HIGH   INJECTION/XSS pattern in field '{e.get('field')}': {str(e.get('value'))[:60]!r} from {e['ip']}")
        elif e["event"] == "ACCOUNT_LOCKED":
            alerts.append(f"MEDIUM ACCOUNT_LOCKED: {e.get('target')}")
        elif e["event"] == "RATE_LIMITED":
            alerts.append(f"MEDIUM RATE_LIMITED request from {e['ip']}")
    print(f"  [3] {len(alerts)} alerts raised:")
    for a in alerts:
        print("     !", a)
    with open(ALERTS, "w") as f:
        f.write("\n".join(alerts) + "\n")
    print(f"  [4] alerts written to {ALERTS}")

if __name__ == "__main__":
    main()
