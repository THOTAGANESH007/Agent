"""
slack_bot.py — clients send IP whitelist requests from Slack.
Socket Mode: outgoing connection only, no public URL needed.
Same pipeline as the web app: Claude -> validator -> admin approval -> executor.
Needs SLACK_BOT_TOKEN, SLACK_APP_TOKEN and SLACK_ADMIN_CHANNEL in .env.
"""
import os
import re
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler

import db
from app import process_request          # reuse the web app's request flow
from executor import execute_plan
from validator import validate

ADMIN_CHANNEL = os.environ["SLACK_ADMIN_CHANNEL"]
MENTION_RE = re.compile(r"<@[A-Z0-9]+>")

bolt = App(token=os.environ["SLACK_BOT_TOKEN"])
db.init_slack_tables()


def esc(text):
    """Escape Slack formatting so client text can't create @channel pings or links."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def post(channel, thread_ts, text):
    bolt.client.chat_postMessage(channel=channel, thread_ts=thread_ts, text=text)


def notify_client(req_id, text):
    thread = db.get_slack_thread(req_id)
    if thread:
        post(thread["channel"], thread["thread_ts"], text)


# ------------------------------------------------------------ client messages
def handle_message(event):
    if event.get("bot_id") or event.get("subtype"):
        return                                           # ignore bots (including ourselves) and edits
    slack_user = event.get("user")
    text = MENTION_RE.sub("", event.get("text", "")).strip()[:1000]
    channel = event["channel"]
    thread_ts = event.get("thread_ts") or event["ts"]
    if not slack_user or not text:
        return

    user = db.get_user_by_slack_id(slack_user)           # only Slack IDs linked on the admin page
    if not user or user["role"] != "client":
        db.audit(f"slack:{slack_user}", "slack_unknown_user", {"channel": channel})
        post(channel, thread_ts, "Sorry, you're not registered for IP whitelisting. Please contact the admin.")
        return
    client = db.get_client(user["client_id"])

    req_id = db.get_request_id_by_thread(channel, thread_ts)
    if req_id:                                           # reply inside an existing request thread
        req = db.get_request(req_id)
        if req["client_id"] != client["id"]:
            post(channel, thread_ts, "This thread belongs to another request. Please start a new message.")
            return
        if req["status"] != "open":
            post(channel, thread_ts, "This request is closed. Please send a new message for a new request.")
            return
    else:                                                # new request = new thread
        req_id = db.create_request(client["id"], user["id"])
        db.save_slack_thread(req_id, channel, thread_ts)
        db.audit(user["email"], "request_created", {"request_id": req_id, "via": "slack"})

    db.add_message(req_id, "user", text)
    process_request(req_id, client, user["email"])     # Claude -> validator -> reply / pending
    post(channel, thread_ts, db.get_messages(req_id)[-1]["content"])

    if db.get_request(req_id)["status"] == "pending":
        send_approval_card(req_id, client)


@bolt.event("app_mention")
def on_mention(event):
    handle_message(event)


@bolt.event("message")
def on_direct_message(event):
    if event.get("channel_type") == "im":
        handle_message(event)


# ------------------------------------------------------------ admin approval
def send_approval_card(req_id, client):
    req = db.get_request(req_id)
    check = validate(req["parsed_form"], client, db.get_targets(client["id"]),
                     db.list_active_rules(client["id"]))
    plan = "\n".join(f"• {s['op']} `{s['ip']}` → {s['target_name']} (`{s['security_group_id']}` port {s['port']})"
                     for s in check["plan"]) or "(no valid plan)"
    convo = "\n".join(f"{'Client' if m['role'] == 'user' else 'Bot'}: {esc(m['content'])}"
                      for m in db.get_messages(req_id))
    bolt.client.chat_postMessage(
        channel=ADMIN_CHANNEL, text=f"Request #{req_id} from {client['name']} needs approval",
        blocks=[
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Request #{req_id}* from *{client['name']}*\n{plan}"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": convo[:2900]}]},
            {"type": "actions", "elements": [
                {"type": "button", "text": {"type": "plain_text", "text": "Approve"}, "style": "primary",
                 "action_id": "approve", "value": str(req_id)},
                {"type": "button", "text": {"type": "plain_text", "text": "Reject"}, "style": "danger",
                 "action_id": "reject", "value": str(req_id)},
            ]},
        ])


def admin_from(body):
    """Only Slack users linked to an ADMIN portal account may approve or reject."""
    user = db.get_user_by_slack_id(body["user"]["id"])
    return user if user and user["role"] == "admin" else None


def close_card(body, text):
    bolt.client.chat_update(channel=body["channel"]["id"], ts=body["message"]["ts"], text=text,
                            blocks=[{"type": "section", "text": {"type": "mrkdwn", "text": text}}])


def refuse(body, action):
    db.audit(f"slack:{body['user']['id']}", f"slack_{action}_refused", {"value": body["actions"][0]["value"]})
    bolt.client.chat_postEphemeral(channel=body["channel"]["id"], user=body["user"]["id"],
                                   text="Only linked admins can do this.")


@bolt.action("approve")
def on_approve(ack, body):
    ack()
    admin = admin_from(body)
    if not admin:
        return refuse(body, "approve")
    req_id = int(body["actions"][0]["value"])
    req = db.get_request(req_id)
    if not req or req["status"] != "pending":
        return close_card(body, f"Request #{req_id} is no longer pending.")
    client = db.get_client(req["client_id"])

    check = validate(req["parsed_form"], client, db.get_targets(client["id"]),
                     db.list_active_rules(client["id"]))       # re-check NOW
    if not check["ok"]:
        text = "Request could not be applied: " + "; ".join(check["errors"])
        db.update_request(req_id, status="failed", result_message=text,
                          decided_by=admin["id"], decided_at=db.now())
    else:
        db.update_request(req_id, status="approved", decided_by=admin["id"], decided_at=db.now())
        db.audit(admin["email"], "request_approved", {"request_id": req_id, "via": "slack"})
        results = execute_plan(req_id, client, check["plan"], admin["email"])
        ok = all(r["ok"] for r in results)
        text = ("✅ Done: " if ok else "⚠️ Partly failed: ") + "; ".join(r["message"] for r in results)
        db.update_request(req_id, status="done" if ok else "failed", result_message=text)

    db.add_message(req_id, "assistant", text)
    notify_client(req_id, text)
    close_card(body, f"*Request #{req_id}* ({client['name']}) approved by <@{body['user']['id']}>\n{text}")


@bolt.action("reject")
def on_reject(ack, body):
    ack()
    admin = admin_from(body)
    if not admin:
        return refuse(body, "reject")
    req_id = int(body["actions"][0]["value"])
    req = db.get_request(req_id)
    if not req or req["status"] != "pending":
        return close_card(body, f"Request #{req_id} is no longer pending.")
    text = "❌ Your request was rejected. Please contact the admin for details."
    db.update_request(req_id, status="rejected", result_message=text,
                      decided_by=admin["id"], decided_at=db.now())
    db.add_message(req_id, "assistant", text)
    db.audit(admin["email"], "request_rejected", {"request_id": req_id, "via": "slack"})
    notify_client(req_id, text)
    close_card(body, f"*Request #{req_id}* rejected by <@{body['user']['id']}>")


if __name__ == "__main__":
    SocketModeHandler(bolt, os.environ["SLACK_APP_TOKEN"]).start()
