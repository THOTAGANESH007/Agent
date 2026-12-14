"""
app.py — the web app for the IP whitelist bot.
Run (localhost only):  uvicorn app:app --host 127.0.0.1 --port 8000
Open from your laptop through an SSH tunnel.
"""
import os
import re
import sqlite3
import time
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

import anthropic
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import DictLoader, Environment
from starlette.middleware.sessions import SessionMiddleware

import db
from ai_parser import parse_request
from executor import execute_plan
from validator import validate

db.init_slack_tables()     # adds the Slack columns/tables if they don't exist yet (safe to repeat)

MAX_MESSAGE_CHARS = 1000

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)   # no public API docs pages
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ["SESSION_SECRET"],
    same_site="strict",      # blocks cross-site form submissions (CSRF)
    https_only=False,        # set to True once the site is served over HTTPS
    max_age=8 * 3600,        # log out after 8 hours
)

# ---------------------------------------------------------------- templates
TEMPLATES = {
"base.html": """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>IP Whitelist Portal</title>
<style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:0 auto;padding:16px;background:#f6f7f9;color:#1d2330}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;gap:8px;flex-wrap:wrap}
.card{background:#fff;border:1px solid #dde1e7;border-radius:10px;padding:16px;margin-bottom:16px}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:6px 8px;border-bottom:1px solid #eee;text-align:left;vertical-align:top}
textarea,input{width:100%;padding:8px;border:1px solid #c9ced6;border-radius:6px;box-sizing:border-box;font:inherit}
button{padding:8px 14px;border:0;border-radius:6px;background:#2f6fde;color:#fff;cursor:pointer;font:inherit}
button.red{background:#c43d3d}button.grey{background:#6b7280}
.msg{padding:8px 12px;border-radius:8px;margin:6px 0;white-space:pre-wrap}.user{background:#e8f0fe}.assistant{background:#f1f3f4}
.badge{padding:2px 8px;border-radius:10px;font-size:12px;background:#e9ecf5}.error{color:#c43d3d}code{font-size:13px}
</style></head><body>
<header><strong>IP Whitelist Portal</strong>
{% if user %}<form method="post" action="/logout" style="margin:0">{{ user.email }} ({{ user.role }})
<button class="grey">Log out</button></form>{% endif %}</header>
{% block content %}{% endblock %}
</body></html>""",

"login.html": """{% extends "base.html" %}{% block content %}
<div class="card" style="max-width:380px;margin:40px auto"><h3>Sign in</h3>
{% if error %}<p class="error">{{ error }}</p>{% endif %}
<form method="post" action="/login">
<p><input name="email" type="email" placeholder="Email" required></p>
<p><input name="password" type="password" placeholder="Password" required></p>
<button>Sign in</button></form></div>{% endblock %}""",

"client.html": """{% extends "base.html" %}{% block content %}
<div class="card"><h3>New request</h3>
<p>Servers you can request access to: {% for t in targets %}<span class="badge">{{ t.name }}</span> {% endfor %}</p>
<form method="post" action="/client/new">
<textarea name="message" rows="3" maxlength="1000" required
 placeholder="e.g. Please whitelist our office IP 8.8.8.8 on prod-api for 2 weeks"></textarea>
<p><button>Send request</button></p></form></div>
<div class="card"><h3>Your whitelisted IPs</h3>
{% if rules %}<table><tr><th>IP</th><th>Server</th><th>Expires</th></tr>
{% for r in rules %}<tr><td><code>{{ r.ip }}</code></td><td>{{ r.target_name }}</td><td>{{ (r.expires_at or '')[:10] }}</td></tr>{% endfor %}
</table>{% else %}<p>None yet.</p>{% endif %}</div>
<div class="card"><h3>Your requests</h3>
{% if requests %}<table><tr><th>#</th><th>Status</th><th>Created (UTC)</th></tr>
{% for r in requests %}<tr><td><a href="/client/request/{{ r.id }}">#{{ r.id }}</a></td>
<td><span class="badge">{{ r.status }}</span></td><td>{{ r.created_at[:16] }}</td></tr>{% endfor %}
</table>{% else %}<p>No requests yet.</p>{% endif %}</div>{% endblock %}""",

"request.html": """{% extends "base.html" %}{% block content %}
<p><a href="/client">&larr; Back</a></p>
<div class="card"><h3>Request #{{ req.id }} <span class="badge">{{ req.status }}</span></h3>
{% for m in messages %}<div class="msg {{ m.role }}"><strong>{{ 'You' if m.role == 'user' else 'Bot' }}:</strong> {{ m.content }}</div>{% endfor %}
{% if req.status == 'open' %}
<form method="post" action="/client/request/{{ req.id }}/reply">
<textarea name="message" rows="2" maxlength="1000" required placeholder="Your reply"></textarea>
<p><button>Reply</button></p></form>{% endif %}</div>{% endblock %}""",

"admin.html": """{% extends "base.html" %}{% block content %}
<p><a href="/admin/users">Client logins &rarr;</a> &nbsp;|&nbsp; <a href="/admin/slack">Slack member IDs &rarr;</a></p>
<div class="card"><h3>Pending approvals ({{ pending|length }})</h3>
{% for p in pending %}<div class="card">
<p><strong>#{{ p.req.id }}</strong> from <span class="badge">{{ p.client.name }}</span> at {{ p.req.created_at[:16] }} UTC</p>
{% for m in p.messages %}<div class="msg {{ m.role }}">{{ m.content }}</div>{% endfor %}
{% if p.check.ok %}<p><strong>Plan (re-checked just now):</strong></p><ul>
{% for s in p.check.plan %}<li>{{ s.op }} <code>{{ s.ip }}</code> &rarr; {{ s.target_name }}
(<code>{{ s.security_group_id }}</code> port {{ s.port }}){% if s.expires_at %}, expires {{ s.expires_at[:10] }}{% endif %}</li>{% endfor %}
</ul>
<form method="post" action="/admin/request/{{ p.req.id }}/approve"><button>Approve</button></form>
{% else %}<p class="error">No longer valid: {{ p.check.errors|join('; ') }}</p>{% endif %}
<form method="post" action="/admin/request/{{ p.req.id }}/reject" style="margin-top:8px">
<input name="reason" maxlength="300" placeholder="Reason (optional, shown to the client)">
<p><button class="red">Reject</button></p></form>
</div>{% else %}<p>Nothing waiting.</p>{% endfor %}</div>
<div class="card"><h3>Active rules</h3>
{% if rules %}<table><tr><th>Client</th><th>IP</th><th>Server</th><th>Security group</th><th>Expires</th></tr>
{% for r in rules %}<tr><td>{{ r.client_name }}</td><td><code>{{ r.ip }}</code></td><td>{{ r.target_name }}</td>
<td><code>{{ r.security_group_id }}</code>:{{ r.port }}</td><td>{{ (r.expires_at or '')[:10] }}</td></tr>{% endfor %}
</table>{% else %}<p>None.</p>{% endif %}</div>
<div class="card"><h3>Recent requests</h3>
<table><tr><th>#</th><th>Client</th><th>Status</th><th>Result</th></tr>
{% for r in recent %}<tr><td>#{{ r.id }}</td><td>{{ r.client_name }}</td><td><span class="badge">{{ r.status }}</span></td>
<td>{{ r.result_message or '' }}</td></tr>{% endfor %}</table></div>
<div class="card"><h3>Audit log</h3>
<table>{% for a in audit %}<tr><td>{{ a.ts[:19] }}</td><td>{{ a.actor }}</td><td>{{ a.event }}</td>
<td><code>{{ (a.details or '')[:150] }}</code></td></tr>{% endfor %}</table></div>{% endblock %}""",

"admin_slack.html": """{% extends "base.html" %}{% block content %}
<p><a href="/admin">&larr; Back to approvals</a></p>
{% if message %}<div class="card" style="border-color:#3b8b3b">{{ message }}</div>{% endif %}
{% if error %}<div class="card error">{{ error }}</div>{% endif %}
<div class="card"><h3>Slack member IDs</h3>
<p>Only portal users linked here can use the Slack bot: clients can send requests, admins can approve or reject.
To find an ID in Slack: open the person's profile &rarr; &#8942; More &rarr; Copy member ID.</p>
<table><tr><th>Email</th><th>Role</th><th>Client</th><th>Slack member ID</th><th></th></tr>
{% for u in users %}<tr><td>{{ u.email }}</td><td>{{ u.role }}</td><td>{{ u.client_name or '' }}</td>
<td>{% if u.slack_user_id %}<code>{{ u.slack_user_id }}</code>{% else %}<span style="color:#6b7280">not linked</span>{% endif %}</td>
<td>{% if u.slack_user_id %}<form method="post" action="/admin/slack/unlink" style="margin:0">
<input type="hidden" name="user_id" value="{{ u.id }}"><button class="red">Unlink</button></form>{% endif %}</td></tr>{% endfor %}
</table></div>
<div class="card"><h3>Link a Slack member ID</h3>
<form method="post" action="/admin/slack/link">
<p>Portal user <select name="user_id">{% for u in users %}<option value="{{ u.id }}">{{ u.email }} ({{ u.role }}{% if u.client_name %}, {{ u.client_name }}{% endif %})</option>{% endfor %}</select></p>
<p><input name="slack_user_id" placeholder="Slack member ID, e.g. U0123ABCD" required></p>
<button>Link</button></form></div>{% endblock %}""",

"admin_users.html": """{% extends "base.html" %}{% block content %}
<p><a href="/admin">&larr; Back to approvals</a></p>
{% if message %}<div class="card" style="border-color:#3b8b3b">{{ message }}</div>{% endif %}
{% if error %}<div class="card error">{{ error }}</div>{% endif %}

<div class="card"><h3>Users</h3>
<table><tr><th>Email</th><th>Role</th><th>Client</th></tr>
{% for u in users %}<tr><td>{{ u.email }}</td><td>{{ u.role }}</td><td>{{ u.client_name or '' }}</td></tr>{% endfor %}
</table>
<form method="post" action="/admin/users/new" style="margin-top:12px">
<p>Client <select name="client_id">{% for c in clients %}<option value="{{ c.id }}">{{ c.name }}</option>{% endfor %}</select></p>
<p><input name="email" type="email" placeholder="Client login email" required></p>
<p><input name="password" type="password" placeholder="Password (min 10 characters)" minlength="10" required></p>
<button>Add client login</button></form></div>
{% endblock %}""",
}

env = Environment(loader=DictLoader(TEMPLATES), autoescape=True)   # autoescape blocks XSS


def render(name, **context):
    return HTMLResponse(env.get_template(name).render(**context))


# ---------------------------------------------------------------- auth helpers
_failed_logins = {}   # email -> timestamps of recent failures


def _locked_out(email):
    recent = [t for t in _failed_logins.get(email, []) if time.time() - t < 15 * 60]
    _failed_logins[email] = recent
    return len(recent) >= 5


def current_user(request):
    user_id = request.session.get("user_id")
    return db.get_user(user_id) if user_id else None


def require(request, role):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    if user["role"] != role:
        raise HTTPException(status_code=403, detail="Not allowed")
    return user


def own_request(user, req_id):
    """A client may only see requests that belong to their own company."""
    req = db.get_request(req_id)
    if not req or req["client_id"] != user["client_id"]:
        raise HTTPException(status_code=404, detail="Not found")
    return req


def _client_names():
    cache = {}
    def name(client_id):
        if client_id not in cache:
            cache[client_id] = db.get_client(client_id)["name"]
        return cache[client_id]
    return name


# ---------------------------------------------------------------- the agent flow
def process_request(req_id, client, actor):
    """Claude reads the conversation -> validator checks -> bot replies or sends for approval."""
    targets = db.get_targets(client["id"])
    active = db.list_active_rules(client["id"])
    try:
        form = parse_request(db.get_messages(req_id), [t["name"] for t in targets])
    except anthropic.APIError as e:
        db.audit("system", "ai_error", {"request_id": req_id, "error": type(e).__name__})
        db.add_message(req_id, "assistant", "Sorry, I'm having a temporary problem. Please reply again in a minute.")
        return

    result = validate(form, client, targets, active)
    db.audit(actor, "request_parsed", {"request_id": req_id, "form": form, "ok": result["ok"]})

    if form["action"] == "list":
        if active:
            lines = [f"{r['ip']} on {r['target_name']} (expires {(r['expires_at'] or '')[:10]})" for r in active]
            text = "Your whitelisted IPs:\n" + "\n".join(lines)
        else:
            text = "You have no whitelisted IPs right now."
        db.add_message(req_id, "assistant", text)
        db.update_request(req_id, status="done", result_message="Listed IPs")
        return

    if form["action"] == "unclear":
        db.add_message(req_id, "assistant", form.get("clarification_needed") or "Could you give more details?")
        return

    if not result["ok"]:
        text = ("I can't submit this request:\n- " + "\n- ".join(result["errors"])
                + "\nPlease reply with a corrected request.")
        db.add_message(req_id, "assistant", text)
        return

    if not result["plan"]:
        text = " ".join(result["notes"]) or "Nothing to change."
        db.add_message(req_id, "assistant", text)
        db.update_request(req_id, status="done", result_message=text)
        return

    db.update_request(req_id, status="pending", parsed_form=form)
    summary = "; ".join(f"{s['op']} {s['ip']} on {s['target_name']}" for s in result["plan"])
    db.add_message(req_id, "assistant",
                   f"Thanks! Your request ({summary}) has been sent for approval. The result will appear here.")
    db.audit(actor, "request_pending", {"request_id": req_id, "summary": summary})


# ---------------------------------------------------------------- routes: login
@app.get("/")
def home(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/admin" if user["role"] == "admin" else "/client", status_code=303)


@app.get("/login")
def login_page():
    return render("login.html", error=None)


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)):
    key = email.lower().strip()
    if _locked_out(key):
        return render("login.html", error="Too many failed attempts. Try again in 15 minutes.")
    user = db.verify_user(key, password)
    if not user:
        _failed_logins.setdefault(key, []).append(time.time())
        db.audit(key, "login_failed")
        return render("login.html", error="Wrong email or password.")
    request.session.clear()
    request.session["user_id"] = user["id"]
    db.audit(user["email"], "login")
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------------- routes: client
@app.get("/client")
def client_home(request: Request):
    user = require(request, "client")
    client = db.get_client(user["client_id"])
    return render("client.html", user=user, targets=db.get_targets(client["id"]),
                  rules=db.list_active_rules(client["id"]),
                  requests=db.list_requests(client_id=client["id"]))


@app.post("/client/new")
def client_new(request: Request, message: str = Form(...)):
    user = require(request, "client")
    message = message.strip()[:MAX_MESSAGE_CHARS]
    if not message:
        return RedirectResponse("/client", status_code=303)
    client = db.get_client(user["client_id"])
    req_id = db.create_request(client["id"], user["id"])
    db.add_message(req_id, "user", message)
    db.audit(user["email"], "request_created", {"request_id": req_id})
    process_request(req_id, client, user["email"])
    return RedirectResponse(f"/client/request/{req_id}", status_code=303)


@app.get("/client/request/{req_id}")
def client_request(request: Request, req_id: int):
    user = require(request, "client")
    req = own_request(user, req_id)
    return render("request.html", user=user, req=req, messages=db.get_messages(req_id))


@app.post("/client/request/{req_id}/reply")
def client_reply(request: Request, req_id: int, message: str = Form(...)):
    user = require(request, "client")
    req = own_request(user, req_id)
    message = message.strip()[:MAX_MESSAGE_CHARS]
    if req["status"] == "open" and message:
        db.add_message(req_id, "user", message)
        process_request(req_id, db.get_client(user["client_id"]), user["email"])
    return RedirectResponse(f"/client/request/{req_id}", status_code=303)


# ---------------------------------------------------------------- routes: admin
@app.get("/admin")
def admin_home(request: Request):
    user = require(request, "admin")
    client_name = _client_names()
    pending = []
    for req in db.list_requests(status="pending"):
        client = db.get_client(req["client_id"])
        check = validate(req["parsed_form"], client, db.get_targets(client["id"]),
                         db.list_active_rules(client["id"]))
        pending.append({"req": req, "client": client, "messages": db.get_messages(req["id"]), "check": check})
    rules = db.list_active_rules()
    for r in rules:
        r["client_name"] = client_name(r["client_id"])
    recent = db.list_requests()[:20]
    for r in recent:
        r["client_name"] = client_name(r["client_id"])
    return render("admin.html", user=user, pending=pending, rules=rules, recent=recent,
                  audit=db.list_audit(30))


@app.post("/admin/request/{req_id}/approve")
def approve(request: Request, req_id: int):
    admin = require(request, "admin")
    req = db.get_request(req_id)
    if not req or req["status"] != "pending":
        raise HTTPException(status_code=409, detail="Request is not pending")
    client = db.get_client(req["client_id"])

    # Re-validate NOW against the current state (things may have changed since the request)
    check = validate(req["parsed_form"], client, db.get_targets(client["id"]),
                     db.list_active_rules(client["id"]))
    if not check["ok"]:
        text = "Request could not be applied: " + "; ".join(check["errors"])
        db.update_request(req_id, status="failed", result_message=text,
                          decided_by=admin["id"], decided_at=db.now())
        db.add_message(req_id, "assistant", text)
        db.audit(admin["email"], "approve_failed_validation", {"request_id": req_id, "errors": check["errors"]})
        return RedirectResponse("/admin", status_code=303)

    db.update_request(req_id, status="approved", decided_by=admin["id"], decided_at=db.now())
    db.audit(admin["email"], "request_approved", {"request_id": req_id})
    results = execute_plan(req_id, client, check["plan"], admin["email"])

    all_ok = all(r["ok"] for r in results)
    text = ("✅ Done: " if all_ok else "⚠️ Partly failed: ") + "; ".join(r["message"] for r in results)
    db.update_request(req_id, status="done" if all_ok else "failed", result_message=text)
    db.add_message(req_id, "assistant", text)
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/request/{req_id}/reject")
def reject(request: Request, req_id: int, reason: str = Form("")):
    admin = require(request, "admin")
    req = db.get_request(req_id)
    if not req or req["status"] != "pending":
        raise HTTPException(status_code=409, detail="Request is not pending")
    reason = reason.strip()[:300]
    text = "❌ Your request was rejected." + (f" Reason: {reason}" if reason else "")
    db.update_request(req_id, status="rejected", result_message=text,
                      decided_by=admin["id"], decided_at=db.now())
    db.add_message(req_id, "assistant", text)
    db.audit(admin["email"], "request_rejected", {"request_id": req_id, "reason": reason})
    return RedirectResponse("/admin", status_code=303)


# ---------------------------------------------------------------- routes: admin Slack member IDs
SLACK_ID_RE = re.compile(r"^[UW][A-Z0-9]{6,15}$")      # Slack member IDs look like U0123ABCD


def _slack_page(user, message=None, error=None):
    return render("admin_slack.html", user=user, users=db.list_users_with_slack(),
                  message=message, error=error)


@app.get("/admin/slack")
def slack_page(request: Request):
    return _slack_page(require(request, "admin"))


@app.post("/admin/slack/link")
def slack_link(request: Request, user_id: int = Form(...), slack_user_id: str = Form(...)):
    admin = require(request, "admin")
    slack_user_id = slack_user_id.strip().upper()
    target = db.get_user(user_id)
    if not target:
        return _slack_page(admin, error="Unknown portal user.")
    if not SLACK_ID_RE.match(slack_user_id):
        return _slack_page(admin, error="That doesn't look like a Slack member ID (it starts with U, e.g. U0123ABCD).")
    try:
        db.set_slack_id(user_id, slack_user_id)
    except sqlite3.IntegrityError:
        return _slack_page(admin, error=f"{slack_user_id} is already linked to another user.")
    db.audit(admin["email"], "slack_linked", {"email": target["email"], "slack_user_id": slack_user_id})
    return _slack_page(admin, message=f"Linked {slack_user_id} to {target['email']}.")


@app.post("/admin/slack/unlink")
def slack_unlink(request: Request, user_id: int = Form(...)):
    admin = require(request, "admin")
    target = db.get_user(user_id)
    if not target:
        return _slack_page(admin, error="Unknown portal user.")
    db.set_slack_id(user_id, None)
    db.audit(admin["email"], "slack_unlinked",
             {"email": target["email"], "slack_user_id": target.get("slack_user_id")})
    return _slack_page(admin, message=f"Slack ID removed from {target['email']}.")


# ---------------------------------------------------------------- routes: admin client logins
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _manage_page(user, message=None, error=None):
    return render("admin_users.html", user=user, clients=db.list_clients(),
                  users=db.list_users_with_slack(), message=message, error=error)


@app.get("/admin/users")
def manage_page(request: Request):
    return _manage_page(require(request, "admin"))


@app.post("/admin/users/new")
def new_user(request: Request, client_id: int = Form(...), email: str = Form(...), password: str = Form(...)):
    admin = require(request, "admin")
    email = email.strip().lower()
    client = db.get_client(client_id)
    if not client:
        return _manage_page(admin, error="Unknown client.")
    if not EMAIL_RE.match(email):
        return _manage_page(admin, error="Please enter a valid email address.")
    if len(password) < 10:
        return _manage_page(admin, error="Password must be at least 10 characters.")
    try:
        db.create_user(email, password, role="client", client_id=client_id)
    except sqlite3.IntegrityError:
        return _manage_page(admin, error=f"A user with email {email} already exists.")
    db.audit(admin["email"], "user_created", {"email": email, "client": client["name"]})   # never log the password
    return _manage_page(admin, message=f"Login {email} created for '{client['name']}'.")
