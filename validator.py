"""
validator.py — the security gate. Plain Python, no AI.
Takes the form Claude filled in and checks it against YOUR rules.
If valid, returns an exact plan (security group, port, IP, expiry) for approval.
"""
import ipaddress
from datetime import datetime, timedelta, timezone

VALID_ACTIONS = {"add", "remove", "replace", "list", "unclear"}
MAX_IPS_PER_REQUEST = 3
MAX_EXPIRY_DAYS = 90


def is_public_ipv4(ip):
    """True only for a single, public IPv4 address (no ranges, no private IPs)."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return addr.version == 4 and addr.is_global


def _clean_ips(raw_ips):
    """Strip spaces and remove duplicates while keeping order."""
    seen, result = set(), []
    for ip in raw_ips or []:
        ip = str(ip).strip()
        if ip and ip not in seen:
            seen.add(ip)
            result.append(ip)
    return result


def validate(form, client, targets, active_rules):
    """
    form:         dict from Claude, e.g. {"action": "add", "ips": ["8.8.8.8"], "target": "prod-api"}
    client:       row from db.get_client(...)
    targets:      list from db.get_targets(client_id)       — this client's allowed targets only
    active_rules: list from db.list_active_rules(client_id) — this client's current IPs only

    Returns {"ok": bool, "errors": [...], "notes": [...], "plan": [...]}
    """
    errors, notes, plan = [], [], []
    action = form.get("action")

    # 1. Action must be known
    if action not in VALID_ACTIONS:
        return {"ok": False, "errors": [f"Unknown action '{action}'"], "notes": [], "plan": []}

    # 2. "list" and "unclear" never change anything
    if action == "list":
        return {"ok": True, "errors": [], "notes": ["Read-only: list current IPs"], "plan": []}
    if action == "unclear":
        question = form.get("clarification_needed") or "Could you give more details?"
        return {"ok": False, "errors": [], "notes": [f"Need clarification: {question}"], "plan": []}

    # 3. Target must belong to THIS client
    targets_by_name = {t["name"]: t for t in targets}
    target = targets_by_name.get(form.get("target"))
    if target is None:
        allowed = ", ".join(targets_by_name) or "none"
        errors.append(f"Unknown target '{form.get('target')}'. Allowed: {allowed}")

    # 4. IPs must be valid single public IPv4 addresses
    ips = _clean_ips(form.get("ips"))
    if not ips:
        errors.append("No IP address given")
    if len(ips) > MAX_IPS_PER_REQUEST:
        errors.append(f"Too many IPs in one request (max {MAX_IPS_PER_REQUEST})")
    for ip in ips:
        if not is_public_ipv4(ip):
            errors.append(f"'{ip}' is not a single public IPv4 address")

    # 5. Expiry must be within limits
    days = form.get("duration_days") or client["default_expiry_days"]
    if not isinstance(days, int) or not (1 <= days <= MAX_EXPIRY_DAYS):
        errors.append(f"Duration must be between 1 and {MAX_EXPIRY_DAYS} days")
        days = client["default_expiry_days"]
    expires_at = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")

    if errors:
        return {"ok": False, "errors": errors, "notes": notes, "plan": []}

    # What this client currently has on this target: ip -> rule row
    owned = {r["ip"]: r for r in active_rules if r["target_id"] == target["id"]}

    def add_step(ip):
        return {"op": "add", "ip": ip, "target_id": target["id"], "target_name": target["name"],
                "security_group_id": target["security_group_id"], "port": target["port"],
                "expires_at": expires_at}

    def remove_step(ip):
        return {"op": "remove", "ip": ip, "rule_db_id": owned[ip]["id"], "target_id": target["id"],
                "target_name": target["name"], "security_group_id": target["security_group_id"],
                "port": target["port"]}

    # 6. Build the exact plan
    if action == "add":
        new_ips = []
        for ip in ips:
            if ip in owned:
                notes.append(f"{ip} is already whitelisted on {target['name']} — skipped")
            else:
                new_ips.append(ip)
        if len(active_rules) + len(new_ips) > client["max_ips"]:
            errors.append(f"Quota exceeded: max {client['max_ips']} active IPs, "
                          f"you have {len(active_rules)}")
        else:
            plan = [add_step(ip) for ip in new_ips]

    elif action == "remove":
        for ip in ips:
            if ip not in owned:
                errors.append(f"{ip} is not whitelisted for you on {target['name']}")
        if not errors:
            plan = [remove_step(ip) for ip in ips]

    elif action == "replace":
        old_ip = str(form.get("old_ip") or "").strip()
        if len(ips) != 1:
            errors.append("Replace needs exactly one new IP")
        if old_ip not in owned:
            errors.append(f"Old IP '{old_ip}' is not whitelisted for you on {target['name']}")
        if not errors:
            plan = [remove_step(old_ip), add_step(ips[0])]

    if errors:
        return {"ok": False, "errors": errors, "notes": notes, "plan": []}
    if not plan:
        notes.append("Nothing to change")
    return {"ok": True, "errors": [], "notes": notes, "plan": plan}
