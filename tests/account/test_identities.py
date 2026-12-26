"""Roles, users, their policies, and what the organization allows."""

from typing import Any

import pytest
from pictures import Known, picture
from variants import ACCOUNT, NUMBER, ROLE, Copy, allow, deny, document, lab, second_role

from cloudsentinel.account.identities import identity, identity_arns
from cloudsentinel.account.limits import limits
from cloudsentinel.account.picture import Picture
from cloudsentinel.account.servers import role_in, servers
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.collect.asks import TAKEN_OUT
from cloudsentinel.iam.document import Policy
from cloudsentinel.iam.request import ABSENT, Unclear

USER = f"arn:aws:iam::{NUMBER}:user/ana"
PROFILE = f"arn:aws:iam::{NUMBER}:instance-profile/"


def seen(account: Copy) -> Picture[Known]:
    return picture(*account.replies.values())


def managed(name: str, *versions: tuple[str, bool, dict[str, Any]]) -> dict[str, Any]:
    return {
        "PolicyName": name,
        "Arn": f"arn:aws:iam::{NUMBER}:policy/{name}",
        "PolicyVersionList": [
            {"VersionId": v, "IsDefaultVersion": counts, "Document": text} for v, counts, text in versions
        ],
    }


def with_user(a: Copy) -> None:
    """Rights from four places: her own policy, a managed one, her group's own, and the group's managed one."""
    everything = a.iam
    names = ("of-ana", "of-team")
    everything["Policies"] = [
        managed(
            n,
            ("v1", False, document(allow("*"))),
            ("v2", True, document(allow(f"s3:Get{n[3:]}"))),
            ("v3", False, document(allow("*"))),
        )
        for n in names
    ]
    attached = [[{"PolicyName": n, "PolicyArn": f"arn:aws:iam::{NUMBER}:policy/{n}"}] for n in names]
    everything["GroupDetailList"] = [
        {
            "GroupName": "other",
            "GroupPolicyList": [{"PolicyName": "x", "PolicyDocument": document(allow("*"))}],
        },
        {
            "GroupName": "team",
            "GroupPolicyList": [{"PolicyName": "own", "PolicyDocument": document(allow("ec2:Run*"))}],
            "AttachedManagedPolicies": attached[1],
        },
    ]
    everything["UserDetailList"] = [
        {
            "UserName": "ana",
            "UserId": "AIDAEXAMPLEANA000001",
            "Arn": USER,
            "Path": "/",
            "GroupList": ["team"],
            "UserPolicyList": [{"PolicyName": "own", "PolicyDocument": document(allow("iam:Get*"))}],
            "AttachedManagedPolicies": attached[0],
            "Tags": [{"Key": "team", "Value": "red"}, {"Key": "note", "Value": TAKEN_OUT}],
        }
    ]


def test_the_rights_of_a_user_come_from_four_places() -> None:
    ana = identity(seen(lab(with_user)), USER)
    actions = [s.actions for p in ana.policies if type(p) is not Unread for s in p.statements]
    assert [a for (a,) in actions] == ["iam:Get*", "s3:Getana", "ec2:Run*", "s3:Getteam"]
    assert (ana.kind, ana.name, ana.trust, ana.boundary) == ("user", "ana", None, None)


def test_a_tag_whose_value_was_taken_out_is_not_a_known_value() -> None:
    ana = identity(seen(lab(with_user)), USER)
    assert ana.tags == {"team": "red"}
    assert ana.unclear_tags == {"note"}


def test_a_group_that_the_reply_does_not_have() -> None:
    def change(a: Copy) -> None:
        with_user(a)
        a.iam["GroupDetailList"].pop()

    gaps = [p for p in identity(seen(lab(change)), USER).policies if type(p) is Unread]
    assert len(gaps) == 1
    with pytest.raises(NotRead, match="policies of group team"):
        gaps[0]["Statement"]


def test_a_role_that_only_a_policy_names() -> None:
    with pytest.raises(NotRead, match="role/gone"):
        identity(seen(lab()), f"arn:aws:iam::{NUMBER}:role/gone")
    assert list(identity_arns(seen(lab()))) == [ROLE, f"arn:aws:iam::{NUMBER}:user/auditor"]


# ---- instance profiles


def test_the_role_in_a_profile() -> None:
    found = role_in(seen(lab()), f"{PROFILE}acme-payments-api-prod-profile")
    assert found is not None
    assert found[0] == ROLE


def test_a_profile_that_no_role_lists_is_asked_for() -> None:
    """AWS shows profiles only below their role. An empty one stands nowhere in the big reply."""
    account = lab()
    p = seen(account)
    with pytest.raises(NotRead):
        role_in(p, f"{PROFILE}empty")
    ask = account.ask("iam", "GetInstanceProfile", InstanceProfileName="empty")
    assert p.wanted == {ask}
    account.put("iam", "GetInstanceProfile", {"InstanceProfile": {"Roles": []}}, InstanceProfileName="empty")
    assert role_in(seen(account), f"{PROFILE}empty") is None
    roles = [{"Arn": ROLE, "RoleName": "acme"}]
    account.put(
        "iam", "GetInstanceProfile", {"InstanceProfile": {"Roles": roles}}, InstanceProfileName="empty"
    )
    assert (role_in(seen(account), f"{PROFILE}empty") or ("", None))[0] == ROLE


def test_deleted_servers_are_left_out_and_stopped_ones_stay() -> None:
    def named(state: str) -> Any:
        return servers(seen(lab(lambda a: a.server.update(State={"Name": state}))), ACCOUNT)

    assert len(named("terminated")) == 0
    assert len(named("stopped")) == 1


# ---- the organization


def member(a: Copy, *unit: dict[str, Any]) -> None:
    org = {"Id": "o-acme", "MasterAccountId": "444455556666", "FeatureSet": "ALL"}
    a.put("organizations", "DescribeOrganization", {"Organization": org})
    up = {NUMBER: ("ou-1", "ORGANIZATIONAL_UNIT"), "ou-1": ("r-1", "ROOT")}
    for child, (parent, kind) in up.items():
        a.put("organizations", "ListParents", {"Parents": [{"Id": parent, "Type": kind}]}, ChildId=child)
    for place in (NUMBER, "ou-1", "r-1"):
        for kind in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
            on = [{"Id": f"p-{place}", "Name": place}] if kind.startswith("SERVICE") else []
            a.put("organizations", "ListPoliciesForTarget", {"Policies": on}, TargetId=place, Filter=kind)
        content = document(allow("*"), *(unit if place == "ou-1" else ()))
        text = {"Policy": {"Content": str(content).replace("'", '"')}}
        a.put("organizations", "DescribePolicy", text, PolicyId=f"p-{place}")


def test_limits_come_level_by_level() -> None:
    found = limits(seen(lab(lambda a: member(a, deny("s3:*")))), ACCOUNT)
    assert type(found.scps) is tuple
    assert [level.name for level in found.scps] == [NUMBER, "ou-1", "r-1"]
    assert [sum(len(p.statements) for p in level.policies if type(p) is Policy) for level in found.scps] == [
        1,
        2,
        1,
    ]
    assert found.rcps is None  # that kind is switched off: nothing hangs anywhere


def test_one_missing_level_makes_all_of_them_unread() -> None:
    account = lab(member)
    ask = account.ask("organizations", "ListParents", ChildId="ou-1")
    account.replies.pop(ask)
    p = seen(account)
    found = limits(p, ACCOUNT)
    assert type(found.scps) is Unread
    assert ask in p.wanted


def test_accounts_without_limits() -> None:
    assert limits(seen(lab()), ACCOUNT).org is ABSENT
    account = lab()
    account.refuse(account.ask("organizations", "DescribeOrganization"))
    found = limits(seen(account), ACCOUNT)
    assert type(found.org) is Unclear
    assert type(found.scps) is Unread
    first = lab(member)
    first.get("organizations", "DescribeOrganization")["Organization"]["MasterAccountId"] = NUMBER
    found = limits(seen(first), ACCOUNT)
    assert (found.management, found.scps, found.rcps) == (True, None, None)


def test_two_roles_do_not_mix() -> None:
    p = seen(lab(second_role()))
    arns = [a for a in identity_arns(p) if ":role/" in a]
    assert len(arns) == 2
    assert [len(identity(p, a).policies) for a in arns] == [1, 1]
    assert identity(p, arns[0]).policies != identity(p, arns[1]).policies
