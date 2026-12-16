import os
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")
REGION  = os.getenv("AWS_REGION") or sys.exit("AWS_REGION is missing in .env")  # e.g. ap-south-1
DEMO_SG = os.getenv("DEMO_SG") or sys.exit("DEMO_SG is missing in .env")  # demo-client-target-sg (listed in the IAM policy)
BOT_SG  = os.getenv("BOT_SG") or sys.exit("BOT_SG is missing in .env")    # your instance's own SG (NOT in the IAM policy)

ec2 = boto3.client("ec2", region_name=REGION)

def try_add_rule(sg_id):
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            DryRun=True,   # only ASK if it's allowed — changes nothing
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                "IpRanges": [{"CidrIp": "203.0.113.25/32", "Description": "dry-run test"}],
            }],
        )
    except ClientError as e:
        print(sg_id, "→", e.response["Error"]["Code"])

try_add_rule(DEMO_SG)
try_add_rule(BOT_SG)
