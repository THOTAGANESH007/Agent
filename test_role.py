import boto3
from botocore.exceptions import ClientError

REGION  = "ap-south-1"      # your region
DEMO_SG = "sg-08b74878c8803b34c"     # demo-client-target-sg (HAS the tag)
BOT_SG  = "sg-08699a77457d7890c"     # your instance's own SG (NO tag)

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
