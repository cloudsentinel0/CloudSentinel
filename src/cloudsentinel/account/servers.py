"""Servers, and the role that each one carries."""

from dataclasses import dataclass
from typing import Any

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.answers import NotRead, Proof, Unread
from cloudsentinel.ids import split_account_id

GONE = "terminated"  # AWS still lists a deleted server for about an hour
IAM = ("iam", "GetAccountAuthorizationDetails")


@dataclass(frozen=True, slots=True)
class Server:
    arn: str
    id: str
    record: Any  # as AWS describes it
    ask: str
    pointer: str

    @property
    def state(self) -> str:
        return str(self.record["State"]["Name"])

    @property
    def profile(self) -> str | None:
        """The ARN of its instance profile, the box that holds the role."""
        found = self.record.get("IamInstanceProfile")
        return found["Arn"] if found else None

    def proof(self, text: str, below: str = "") -> Proof:
        return Proof(text, self.ask, self.pointer + below)


def servers[K: Known](picture: Picture[K], account: str) -> dict[str, Server] | Unread:
    """By ARN, without the deleted ones."""
    return picture.once(("servers",), lambda: _servers(picture, account))


def _servers[K: Known](picture: Picture[K], account: str) -> dict[str, Server] | Unread:
    found = picture.rows("ec2", "DescribeInstances")
    if type(found) is Unread:
        return found
    partition, number = split_account_id(account)
    ask = str(picture.ask("ec2", "DescribeInstances"))
    made = [
        Server(
            f"arn:{partition}:ec2:{picture.region}:{number}:instance/{one['InstanceId']}",
            one["InstanceId"],
            one,
            ask,
            f"/Reservations/{n}/Instances/{m}",
        )
        for n, reservation in enumerate(found)
        for m, one in enumerate(reservation["Instances"])
    ]
    return {s.arn: s for s in made if s.state != GONE}


def server[K: Known](picture: Picture[K], account: str, arn: str) -> Server:
    found = servers(picture, account).get(arn)
    if found is None:
        raise NotRead(str(picture.ask("ec2", "DescribeInstances")), f"server {short(arn)}")
    return found


def short(arn: str) -> str:
    """i-0abc, web-role, or the bucket's name."""
    return arn.rpartition("/")[2] if "/" in arn else arn.rpartition(":")[2]


def _profiles[K: Known](picture: Picture[K]) -> dict[str, tuple[str, str]]:
    """Profile -> its role, and where that stands."""
    everything = picture.get(*IAM)
    if type(everything) is Unread:
        return {}
    return {
        one["Arn"]: (role["Arn"], f"/RoleDetailList/{n}/InstanceProfileList/{m}")
        for n, role in enumerate(everything["RoleDetailList"])
        for m, one in enumerate(role.get("InstanceProfileList", []))
    }


def role_in[K: Known](picture: Picture[K], profile: str) -> tuple[str, Proof] | None:
    """The role in a profile. None: it is empty. AWS lists profiles only below their role, so we ask for the others."""
    ask = str(picture.ask(*IAM))
    if found := picture.once(("profiles",), lambda: _profiles(picture)).get(profile):
        arn, place = found
        return arn, Proof(f"instance profile {short(profile)} holds {short(arn)}", ask, place)
    name = short(profile)
    alone = picture.get("iam", "GetInstanceProfile", InstanceProfileName=name)
    roles = alone["InstanceProfile"]["Roles"]
    if not roles:
        return None
    ask = str(picture.ask("iam", "GetInstanceProfile", InstanceProfileName=name))
    text = f"instance profile {name} holds {roles[0]['RoleName']}"
    return roles[0]["Arn"], Proof(text, ask, "/InstanceProfile/Roles/0")
