"""
aws_ops.py — the ONLY file that talks to AWS.
Adds, lists and removes whitelisted IPs on security groups.
Credentials come automatically from the instance's IAM role (no keys in code).
"""
import ipaddress
import os
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")   # loaded here too, because expire.py and tests import this file directly
REGION = os.getenv("AWS_REGION")
if not REGION:
    raise RuntimeError("AWS_REGION is missing in .env (for example AWS_REGION=ap-south-1)")
ec2 = boto3.client("ec2", region_name=REGION)


def _check_ip(ip):
    """Safety check (defense in depth): allow only a single public IPv4 address.
    Returns it in CIDR form x.x.x.x/32. Raises ValueError otherwise."""
    addr = ipaddress.ip_address(ip)  # fails for ranges like 0.0.0.0/0 or junk text
    if addr.version != 4:
        raise ValueError("Only IPv4 addresses are supported for now")
    if not addr.is_global:
        raise ValueError(f"{ip} is not a public internet IP")
    return f"{ip}/32"


def list_rules(sg_id):
    """Return the inbound rules of a security group as simple dicts."""
    try:
        resp = ec2.describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [sg_id]}]
        )
    except ClientError as e:
        return {"ok": False, "message": f"AWS error: {e.response['Error']['Code']}"}

    rules = []
    for r in resp["SecurityGroupRules"]:
        if r["IsEgress"]:  # skip outbound rules
            continue
        rules.append({
            "rule_id": r["SecurityGroupRuleId"],
            "ip": r.get("CidrIpv4"),
            "port": r.get("FromPort"),
            "description": r.get("Description", ""),
        })
    return rules


def add_ip(sg_id, ip, port, description):
    """Whitelist one IP on one TCP port."""
    try:
        cidr = _check_ip(ip)
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": cidr, "Description": description}],
            }],
        )
        return {"ok": True, "message": f"Whitelisted {cidr} on port {port}"}
    except ValueError as e:
        return {"ok": False, "message": str(e)}
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "InvalidPermission.Duplicate":
            return {"ok": True, "message": f"{ip} is already whitelisted on port {port}"}
        return {"ok": False, "message": f"AWS error: {code}"}


def remove_ip(sg_id, ip, port):
    """Remove a whitelisted IP from one TCP port."""
    try:
        cidr = _check_ip(ip)
        resp = ec2.revoke_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": cidr}],
            }],
        )
        if resp.get("UnknownIpPermissions"):
            return {"ok": False, "message": f"{ip} was not whitelisted on port {port}"}
        return {"ok": True, "message": f"Removed {cidr} from port {port}"}
    except ValueError as e:
        return {"ok": False, "message": str(e)}
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "InvalidPermission.NotFound":
            return {"ok": False, "message": f"{ip} was not whitelisted on port {port}"}
        return {"ok": False, "message": f"AWS error: {code}"}
