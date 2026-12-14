"""
executor.py — runs an APPROVED plan. The only place where real AWS changes are triggered.
Every step is recorded in the database and the audit log.
"""
import aws_ops
import db


def execute_plan(request_id, client, plan, actor):
    """Run each step of a validated plan. Returns a list of {"ok": ..., "message": ...}."""
    results = []
    for step in plan:
        if step["op"] == "add":
            description = f"client={client['name']};req={request_id};expires={step['expires_at'][:10]}"
            result = aws_ops.add_ip(step["security_group_id"], step["ip"], step["port"], description)
            if result["ok"]:
                db.add_rule(client["id"], step["target_id"], request_id, step["ip"], step["expires_at"])

        elif step["op"] == "remove":
            result = aws_ops.remove_ip(step["security_group_id"], step["ip"], step["port"])
            if result["ok"] or "was not whitelisted" in result["message"]:
                db.mark_rule_removed(step["rule_db_id"])     # keep the DB in sync with AWS

        else:
            result = {"ok": False, "message": f"Unknown step '{step['op']}'"}

        db.audit(actor, f"rule_{step['op']}", {
            "request_id": request_id, "client": client["name"], "ip": step["ip"],
            "security_group_id": step["security_group_id"], "port": step["port"], "result": result,
        })
        results.append(result)
    return results
