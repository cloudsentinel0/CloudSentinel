"""One call, several checks. Reading an encrypted file also asks the key, and starting a server asks six things.

AWS's own list of actions leaves out what a service checks in the caller's name, so this is a table of our own.
"""

from collections.abc import Callable
from dataclasses import dataclass, replace

from cloudsentinel.answers import ALL, Answer

from .decide import Policies, decide
from .request import ABSENT, CHOSEN, Place, Request

_READ, _WRITE = ("kms:Decrypt",), ("kms:GenerateDataKey", "kms:Decrypt")
_ON_THE_KEY = {
    "s3:getobject": _READ,
    "s3:getobjectversion": _READ,
    "s3:putobject": ("kms:GenerateDataKey",),
    "secretsmanager:getsecretvalue": _READ,
    "secretsmanager:putsecretvalue": _WRITE,
    "ssm:getparameter": _READ,
    "ssm:getparameters": _READ,
    "ssm:getparametersbypath": _READ,
    "ssm:getparameterhistory": _READ,
    "sqs:receivemessage": _READ,
    "sqs:sendmessage": _WRITE,
    "sns:publish": _WRITE,
}


@dataclass(frozen=True, slots=True)
class Key:
    arn: str
    owner: str


def checks(q: Request, *, key: Key | None = None, secrets: tuple[str, ...] = ()) -> tuple[Request, ...]:
    """Every question AWS asks for this call, the first one included. All must be a yes.

    `key`: the thing is encrypted with it. `secrets`: what a batch call wants to read.
    """
    action = q.action.lower()
    out = [q]
    if key is not None:
        out += [_for_the_caller(q, on_key, key) for on_key in _ON_THE_KEY.get(action, ())]
    if action == "secretsmanager:batchgetsecretvalue":
        out += [replace(q, action="secretsmanager:GetSecretValue", resource=secret) for secret in secrets]
    if action == "lambda:invokefunctionurl":
        out.append(replace(q, action="lambda:InvokeFunction", extra={"lambda:InvokedViaFunctionUrl": "true"}))
    if action == "ssm:sendcommand" and ":document/" not in q.resource:
        region = q.resource.split(":")[3]
        out.append(replace(q, resource=f"arn:aws:ssm:{region}::document/AWS-RunShellScript"))
    return tuple(out)


def _for_the_caller(q: Request, action: str, key: Key) -> Request:
    """The service asks the key in the caller's name. The way the caller came doesn't count any more."""
    via = f"{q.service}.{key.arn.split(':')[3]}.amazonaws.com"
    return Request(
        caller=q.caller,
        action=action,
        resource=key.arn,
        owner=key.owner,
        place=Place.THROUGH_AWS,
        extra={"kms:ViaService": via},
    )


def start_server(q: Request, *, subnet: str, group: str, role: str | None) -> tuple[Request, ...]:
    """ec2:RunInstances asks about each thing it touches. The resource of `q` gives the region."""
    region, account = q.resource.split(":")[3], q.owner
    here = f"arn:aws:ec2:{region}:{account}"
    of_server = {k: CHOSEN for k in ("ec2:InstanceType", "ec2:MetadataHttpTokens", "ec2:InstanceMarketType")}
    others = dict.fromkeys(of_server, ABSENT)
    things = [
        f"arn:aws:ec2:{region}::image/ami-picked",
        *(f"{here}:subnet/{subnet}", f"{here}:security-group/{group}"),
        *(f"{here}:network-interface/*", f"{here}:volume/*"),
    ]
    server = replace(q, action="ec2:RunInstances", resource=f"{here}:instance/*", extra=of_server)
    out = [server, *(replace(server, resource=thing, extra=others) for thing in things)]
    if role:
        passed = {"iam:PassedToService": "ec2.amazonaws.com"}
        out.append(replace(q, action="iam:PassRole", resource=role, extra=passed))
    return tuple(out)


def ways_to_read_parameter(q: Request) -> tuple[Request, ...]:
    """One yes is enough. A call for a whole path is only checked on the path: it also returns a parameter that is
    denied by name."""
    head, _, name = q.resource.partition(":parameter/")
    parts = name.split("/")
    above = ["/".join(parts[:i]) for i in range(len(parts) - 1, -1, -1)] if len(parts) > 1 else []
    return (
        replace(q, action="ssm:GetParameter"),
        *(
            replace(q, action="ssm:GetParametersByPath", resource=f"{head}:parameter/{path}")
            for path in above
        ),
    )


def may(questions: tuple[Request, ...], policies: Callable[[Request], Policies]) -> Answer:
    """All checks of one call. Never stops at an unknown: a later sure no settles it."""
    return ALL(*(decide(q, policies(q)) for q in questions))
