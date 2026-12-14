"""
test_ops.py — checks that aws_ops.py works AND that the safety fences hold.
"""
from aws_ops import add_ip, remove_ip, list_rules

DEMO_SG = "sg-08b74878c8803b34c"   # demo-client-target-sg (tagged ManagedBy=ip-whitelist-bot)
BOT_SG  = "sg-08699a77457d7890c"   # the instance's own SG (NOT tagged)

print("1. Add:          ", add_ip(DEMO_SG, "8.8.8.8", 443, "client=demo;expires=2027-01-12"))
print("2. Add again:    ", add_ip(DEMO_SG, "8.8.8.8", 443, "client=demo;expires=2027-01-12"))
print("3. List:         ", list_rules(DEMO_SG))
print("4. Private IP:   ", add_ip(DEMO_SG, "10.0.0.5", 443, "should fail"))
print("5. Whole internet:", add_ip(DEMO_SG, "0.0.0.0/0", 443, "should fail"))
print("6. Untagged SG:  ", add_ip(BOT_SG, "8.8.8.8", 22, "should be blocked by IAM"))
print("7. Remove:       ", remove_ip(DEMO_SG, "8.8.8.8", 443))
print("8. Remove again: ", remove_ip(DEMO_SG, "8.8.8.8", 443))
print("9. List:         ", list_rules(DEMO_SG))
