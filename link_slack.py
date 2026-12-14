"""link_slack.py — connect a portal user (client or admin) to their Slack member ID from the terminal.
The admin portal page /admin/slack does the same thing in the browser."""
import db

db.init_slack_tables()
email = input("Portal user email: ").strip()
slack_id = input("Slack member ID (e.g. U0123ABCD): ").strip().upper()
if not (slack_id[:1] in ("U", "W") and slack_id.isalnum()):
    raise SystemExit("That doesn't look like a Slack member ID")
if db.link_slack_user(email, slack_id):
    db.audit("admin-cli", "slack_linked", {"email": email, "slack_user_id": slack_id})
    print("✅ Linked")
else:
    print("No portal user with that email")
