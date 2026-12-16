"""
seed.py — run ONCE to create the admin account, a demo client, its target and a client user.
Passwords are typed in at runtime (never written in code).
"""
import os
import sqlite3
import sys
from getpass import getpass
from pathlib import Path

from dotenv import load_dotenv

import db

load_dotenv(Path(__file__).parent / ".env")
DEMO_SG = os.getenv("DEMO_SG") or sys.exit("DEMO_SG is missing in .env")   # demo-client-target-sg (listed in the IAM policy)

db.init_db()

try:
    # 1. Admin (you)
    admin_email = input("Admin email: ")
    admin_pw = getpass("Admin password (min 10 chars): ")
    if len(admin_pw) < 10:
        raise SystemExit("Password too short")
    db.create_user(admin_email, admin_pw, role="admin")
    print("✅ Admin created")

    # 2. Demo client with one allowed target
    client_id = db.add_client("demo", max_ips=5, default_expiry_days=30)
    db.add_target(client_id, "prod-api", DEMO_SG, 443)
    print("✅ Client 'demo' created with target 'prod-api' (port 443)")

    # 3. A login for the demo client
    client_email = input("Demo client user email: ")
    client_pw = getpass("Demo client password (min 10 chars): ")
    if len(client_pw) < 10:
        raise SystemExit("Password too short")
    db.create_user(client_email, client_pw, role="client", client_id=client_id)
    print("✅ Demo client user created")

    db.audit("system", "seed_completed", {"client": "demo"})
except sqlite3.IntegrityError as e:
    print(f"⚠️  Already exists, skipped: {e}")
