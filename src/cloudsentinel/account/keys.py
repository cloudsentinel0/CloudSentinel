"""Encryption keys: which one is meant, its policies, and its grants."""

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.iam.calls import Key
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.special import KeyGrant
from cloudsentinel.ids import Arn, split_account_id

OF_AWS = "key/aws-managed-for-"  # stands for the key's real ID, which nobody has to look up


def aws_key(account: str, region: str, service: str) -> Key:
    """AWS's own key for one service. Its policy is the same everywhere, so nobody has to read it."""
    partition, number = split_account_id(account)
    return Key(f"arn:{partition}:kms:{region}:{number}:{OF_AWS}{service}", number)


def find_key[K: Known](picture: Picture[K], written: str, account: str, region: str) -> Key:
    """`written`: an ARN, an ID or an alias, as settings name keys. The key is in the region of the thing."""
    partition, number = split_account_id(account)
    full = written if written.startswith(("arn:", "alias/")) else f"key/{written}"
    arn = Arn.parse(full if full.startswith("arn:") else f"arn:{partition}:kms:{region}:{number}:{full}")
    if arn is None:
        raise NotRead(written, "a key with a name we don't understand")
    if not arn.resource.startswith("alias/"):
        return Key(str(arn), arn.account)
    if arn.resource.startswith("alias/aws/"):
        return aws_key(f"{partition}:{arn.account}", arn.region, arn.resource.removeprefix("alias/aws/"))
    if arn.account != number:
        raise NotRead(str(arn), "which key of another account an alias means")
    for one in picture.get("kms", "ListAliases", region=arn.region)["Aliases"]:
        if one["AliasName"] == arn.resource and one.get("TargetKeyId"):
            return Key(f"arn:{partition}:kms:{arn.region}:{number}:key/{one['TargetKeyId']}", number)
    raise NotRead(str(picture.ask("kms", "ListAliases", region=arn.region)), f"the key behind {arn.resource}")


def _arn(key: Key) -> Arn:
    if arn := Arn.parse(key.arn):
        return arn
    raise ValueError("find_key only makes keys with an ARN")


def key_policies[K: Known](picture: Picture[K], key: Key) -> tuple[Policy | Unread, ...] | Unread:
    arn = _arn(key)
    if arn.resource.startswith(OF_AWS):
        return (_of_aws(key.owner, f"{arn.resource.removeprefix(OF_AWS)}.{arn.region}.amazonaws.com"),)
    of = {"KeyId": key.arn}
    ask = str(picture.ask("kms", "GetKeyPolicy", region=arn.region, **of))
    found = picture.get("kms", "GetKeyPolicy", region=arn.region, **of)
    name = f"policy of key {arn.resource.removeprefix('key/')}"
    if type(found) is Unread:
        return Unread(ask, name)
    own = parse(found["Policy"], name, ask, "/Policy")
    names = picture.get("kms", "ListKeyPolicies", region=arn.region, **of)
    whole = picture.complete("kms", "ListKeyPolicies", region=arn.region, **of)
    if type(names) is Unread or not whole or set(names["PolicyNames"]) - {"default"}:
        more = str(picture.ask("kms", "ListKeyPolicies", region=arn.region, **of))
        return own, Unread(more, f"whether {name.removeprefix('policy of ')} is also shared in another way")
    return (own,)


def _of_aws(account: str, via: str) -> Policy:
    """As AWS shows it: everybody in the account, but only through this one service."""
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": "*"},
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"],
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:CallerAccount": account, "kms:ViaService": via}},
    }
    return parse({"Version": "2012-10-17", "Statement": [statement]}, "policy of AWS's own key", "")


def grants[K: Known](picture: Picture[K], key: Key) -> tuple[KeyGrant, ...] | Unread:
    arn = _arn(key)
    if arn.resource.startswith(OF_AWS):
        return ()  # only AWS makes grants on them, for its own services
    of = {"KeyId": key.arn}
    ask = str(picture.ask("kms", "ListGrants", region=arn.region, **of))
    found = picture.get("kms", "ListGrants", region=arn.region, **of)
    if type(found) is Unread or not picture.complete("kms", "ListGrants", region=arn.region, **of):
        return Unread(ask, "grants on the key")
    return tuple(
        KeyGrant(
            g["GranteePrincipal"],
            tuple(g["Operations"]),
            bool(g.get("Constraints")),
            ask,
            f"/Grants/{n}",
        )
        for n, g in enumerate(found["Grants"])
        if "GranteePrincipal" in g
    )
