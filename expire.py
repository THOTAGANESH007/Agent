"""
expire.py — removes whitelisted IPs whose expiry time has passed.
Run automatically every hour by the systemd timer "whitelist-expiry.timer".
Preview without changing anything:  python3 expire.py --dry-run
"""
import sys

import aws_ops
import db


def main(dry_run=False):
    expired = db.list_expired_rules()      # only rules the bot created, not yet removed, expiry passed
    if not expired:
        print("No expired rules.")
        return 0

    failures = 0
    for r in expired:
        label = f"rule #{r['id']}: {r['ip']} on {r['security_group_id']}:{r['port']} (expired {r['expires_at']})"
        if dry_run:
            print("[dry-run] would remove", label)
            continue

        result = aws_ops.remove_ip(r["security_group_id"], r["ip"], r["port"])
        gone = result["ok"] or "was not whitelisted" in result["message"]   # already gone also counts

        if gone:
            db.mark_rule_removed(r["id"])                                     # keep the DB in sync with AWS
            if r["request_id"]:                                               # tell the client in their request
                db.add_message(r["request_id"], "assistant",
                               f"⏰ Access for {r['ip']} has expired and was removed automatically. "
                               "Send a new request if you still need it.")
            print("removed", label)
        else:
            failures += 1
            print("FAILED", label, "-", result["message"])

        db.audit("expiry-job", "rule_expired" if gone else "rule_expiry_failed", {
            "rule_id": r["id"], "client_id": r["client_id"], "ip": r["ip"],
            "security_group_id": r["security_group_id"], "port": r["port"], "result": result,
        })

    return 1 if failures else 0        # a non-zero exit marks the run as failed in systemd


if __name__ == "__main__":
    sys.exit(main(dry_run="--dry-run" in sys.argv))
