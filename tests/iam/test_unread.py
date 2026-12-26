"""One policy among several that nobody could read. The others count, and this one stays a gap."""

from cloudsentinel.answers import Unread, Value
from cloudsentinel.iam.decide import Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.public import is_public_policy
from cloudsentinel.iam.request import Caller, Request

GAP = Unread("iam GetPolicy", "policy 'x'")
ROLE = Caller("arn:aws:iam::111122223333:role/web", "role", "111122223333")
READ = Request(ROLE, "s3:GetObject", "arn:aws:s3:::acme/x", "111122223333")


def policy(effect: str, action: str = "s3:GetObject", **more: object) -> Policy:
    said = {"Effect": effect, "Action": action, "Resource": "*"} | more
    return parse(
        {"Version": "2012-10-17", "Statement": [said]}, "p", "ask", "", identity="Principal" not in more
    )


def test_a_policy_of_the_caller() -> None:
    assert decide(READ, Policies(identity=(policy("Allow", "ec2:*"),))).value is Value.DENIED
    assert decide(READ, Policies(identity=(policy("Allow", "ec2:*"), GAP))).value is Value.UNKNOWN
    # It may hold a Deny, so not even a clear Allow is a sure yes
    assert decide(READ, Policies(identity=(policy("Allow"), GAP))).value is Value.UNKNOWN
    assert decide(READ, Policies(identity=(policy("Deny"), GAP))).value is Value.DENIED


def test_is_it_public() -> None:
    everyone, ours = policy("Allow", Principal="*"), policy("Allow", Principal={"AWS": "111122223333"})
    assert is_public_policy([ours]).value is Value.DENIED
    assert is_public_policy([ours, GAP]).value is Value.UNKNOWN
    assert is_public_policy([everyone, GAP]).value is Value.ALLOWED
