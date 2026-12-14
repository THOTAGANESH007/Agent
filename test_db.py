"""
test_db.py — checks the database works end to end.
"""
from getpass import getpass

import db

client = db.get_client_by_name("demo")
print("1. Client:   ", client)
print("2. Targets:  ", db.get_targets(client["id"]))

email = input("Log in as demo client — email: ")
user = db.verify_user(email, getpass("password: "))
print("3. Login OK: ", user is not None, user)
print("4. Bad login:", db.verify_user(email, "wrong-password"))

req_id = db.create_request(client["id"], user["id"])
db.add_message(req_id, "user", "Please whitelist my IP 8.8.8.8")
db.add_message(req_id, "assistant", "Which server: prod-api?")
db.add_message(req_id, "user", "Yes, prod-api")
print("5. Conversation (what Claude will see):", db.get_messages(req_id))

db.update_request(req_id, status="pending",
                  parsed_form={"action": "add", "ips": ["8.8.8.8"], "target": "prod-api"})
print("6. Request:  ", db.get_request(req_id))
print("7. Pending:  ", [r["id"] for r in db.list_requests(status="pending")])

db.audit(email, "request_submitted", {"request_id": req_id})
print("8. Audit:    ", db.list_audit(limit=2))
