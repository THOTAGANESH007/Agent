"""
test_validator.py — checks every safety rule. Does NOT touch AWS.
"""
import db
from validator import validate

client = db.get_client_by_name("demo")
targets = db.get_targets(client["id"])
prod = targets[0]

# Pretend this client already has 1.1.1.1 whitelisted on prod-api
active = [{"id": 99, "target_id": prod["id"], "ip": "1.1.1.1"}]

cases = [
    ("1. Valid add",           {"action": "add", "ips": ["8.8.8.8"], "target": "prod-api"}),
    ("2. Already whitelisted", {"action": "add", "ips": ["1.1.1.1"], "target": "prod-api"}),
    ("3. Private IP",          {"action": "add", "ips": ["192.168.1.10"], "target": "prod-api"}),
    ("4. Whole internet",      {"action": "add", "ips": ["0.0.0.0/0"], "target": "prod-api"}),
    ("5. Unknown target",      {"action": "add", "ips": ["8.8.8.8"], "target": "prod-db"}),
    ("6. Too many IPs",        {"action": "add", "ips": ["8.8.8.8", "8.8.4.4", "9.9.9.9", "4.4.4.4"],
                                "target": "prod-api"}),
    ("7. Remove not owned",    {"action": "remove", "ips": ["9.9.9.9"], "target": "prod-api"}),
    ("8. Remove owned",        {"action": "remove", "ips": ["1.1.1.1"], "target": "prod-api"}),
    ("9. Replace",             {"action": "replace", "ips": ["8.8.8.8"], "old_ip": "1.1.1.1",
                                "target": "prod-api"}),
    ("10. Bad duration",       {"action": "add", "ips": ["8.8.8.8"], "target": "prod-api",
                                "duration_days": 365}),
    ("11. List",               {"action": "list", "ips": []}),
    ("12. Unclear",            {"action": "unclear", "ips": [],
                                "clarification_needed": "Which server do you need access to?"}),
    ("13. Evil action",        {"action": "delete_everything", "ips": []}),
]

for name, form in cases:
    result = validate(form, client, targets, active)
    status = "✅ OK  " if result["ok"] else "⛔ NO  "
    detail = result["errors"] or result["notes"] or [
        f"{s['op']} {s['ip']} → {s['security_group_id']}:{s['port']}" for s in result["plan"]]
    print(f"{status}{name}: {detail}")
