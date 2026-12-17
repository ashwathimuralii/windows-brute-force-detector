import random
import pandas as pd
from datetime import datetime, timedelta

random.seed(42)
rows = []
start = datetime(2026, 12, 1, 8, 0, 0)

def add(time, user, ip, ltype=3):
    rows.append({"TimeCreated": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "TargetUserName": user, "IpAddress": ip,
                 "LogonType": ltype, "WorkstationName": "-"})

# normal noise: occasional typos from normal users
for _ in range(40):
    t = start + timedelta(minutes=random.randint(0, 600))
    add(t, random.choice(["aswathi", "guest", "admin"]), random.choice(["192.168.1.10", "192.168.1.22", "192.168.1.35"]), 2)

# attacker 1: brute force one account, 60 tries in 4 minutes
t0 = start + timedelta(hours=3)
for i in range(60):
    add(t0 + timedelta(seconds=i * 4), "administrator", "203.0.113.50")

# attacker 2: password spraying, many usernames, few tries each
t0 = start + timedelta(hours=6)
for i, u in enumerate(["admin", "root", "user", "test", "guest", "sql", "backup", "support"]):
    for j in range(3):
        add(t0 + timedelta(seconds=i * 10 + j), u, "198.51.100.77")

pd.DataFrame(rows).sort_values("TimeCreated").to_csv("sample_failed_logins.csv", index=False)
print("Created sample_failed_logins.csv with", len(rows), "rows")
