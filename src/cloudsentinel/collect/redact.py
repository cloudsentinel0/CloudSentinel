"""Takes logins out of a reply before anything is saved, logged or shown.

Settings that hold free text are never saved, not even their harmless part: a login we don't recognise would be saved
with it. What stays is what was found, on which line, and a fingerprint.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from cloudsentinel.collect.asks import Reply
from cloudsentinel.collect.logins import find, opened, summary, without_logins, without_sure_logins

VERSION = 1  # one more whenever we find more. Replies that an older version cleaned are then read again
TAKEN_OUT = (
    "[a login was taken out]"  # in place of a tag or description. What a rule needs from it is then unknown
)

# Fields where people type anything. A list on the way is not named.
LB_ACTIONS = (
    "AuthenticateOidcConfig.ClientSecret",
    "AuthenticateOidcConfig.AuthenticationRequestExtraParams",
    "AuthenticateCognitoConfig.AuthenticationRequestExtraParams",
    "FixedResponseConfig.MessageBody",
)
FREE_TEXT: Mapping[str, tuple[str, ...]] = {
    "ec2:DescribeInstanceAttribute": ("UserData.Value",),
    "ec2:DescribeLaunchTemplateVersions": ("LaunchTemplateVersions.LaunchTemplateData.UserData",),
    "autoscaling:DescribeLaunchConfigurations": ("LaunchConfigurations.UserData",),
    "lambda:ListFunctions": (
        "Functions.Environment.Variables",
        "Functions.ImageConfigResponse.ImageConfig.Command",
        "Functions.ImageConfigResponse.ImageConfig.EntryPoint",
    ),
    "cloudformation:DescribeStacks": (
        "Stacks.Parameters.ParameterValue",
        "Stacks.Parameters.ResolvedValue",
        "Stacks.Outputs.OutputValue",
    ),
    # A site and its load balancer often share a secret header, so that nobody can go around the site
    "cloudfront:GetDistributionConfig": (
        "DistributionConfig.Origins.Items.CustomHeaders.Items.HeaderValue",
        "DistributionConfig.TenantConfig.ParameterDefinitions.Definition.StringSchema.DefaultValue",
    ),
    "elbv2:DescribeListeners": tuple(f"Listeners.DefaultActions.{a}" for a in LB_ACTIONS),
    "elbv2:DescribeRules": (
        *(f"Rules.Actions.{a}" for a in LB_ACTIONS),
        "Rules.Conditions.HttpHeaderConfig.Values",
        "Rules.Conditions.HttpHeaderConfig.RegexValues",
        "Rules.Conditions.QueryStringConfig.Values.Value",
    ),
    "rds:DescribeDBInstances": ("DBInstances.PendingModifiedValues.MasterUserPassword",),
    "rds:DescribeDBClusters": ("DBClusters.PendingModifiedValues.MasterUserPassword",),
}
NAMES = (
    "ParameterKey",
    "OutputKey",
    "HeaderName",
    "HttpHeaderName",
    "Key",
)  # what the text next to it is called
POLICIES = {
    "Policy",
    "ResourcePolicy",
    "PolicyDocument",
    "AssumeRolePolicyDocument",
    "Document",
    "PolicyText",
    "Content",
}
SENTENCES = re.compile(r"(?i)(?:description|comment|notes?|reason|message)$")
# An event of CloudTrail holds the whole request. We only want to know who made a change, and with what.
OF_AN_EVENT = ("eventTime", "eventSource", "eventName", "userAgent", "sessionCredentialFromConsole")

Path = tuple[str, ...]


class Redactor:
    def __init__(self, key: bytes) -> None:
        """`key` makes the fingerprints. It never leaves this computer."""
        self._key = key

    def reply(self, reply: Reply) -> Reply:
        text = reply.error_text
        name = f"{reply.ask.service}:{reply.ask.operation}"
        return replace(
            reply,
            content=None if reply.content is None else self.content(name, reply.content),
            error_text=None if text is None else without_logins(text),
        )

    def content(self, call: str, content: dict[str, Any]) -> dict[str, Any]:
        """A new one. What came in is not changed."""
        paths = [tuple(p.split(".")) for p in FREE_TEXT.get(call, ())]
        cleaned: dict[str, Any] = self._clean(content, paths)
        return cleaned

    def _clean(self, value: Any, paths: list[Path], key: str = "", name: str = "") -> Any:
        """`paths` lead from here to free text. `key` is the field we are in, `name` what stands next to it."""
        if () in paths:
            return self._take_out(value, name, encoded=key == "UserData" or name == "UserData")
        if isinstance(value, list):
            return [self._clean(v, paths, key, name) for v in value]
        if isinstance(value, dict):
            if key in POLICIES and "Statement" in value:
                return value
            near = (
                "UserData" if key == "UserData" else next((str(value[n]) for n in NAMES if value.get(n)), "")
            )
            # {"team": "web"} is named by its key, {"Key": "team", "Value": "web"} is not
            by_name = key in ("Tags", "tags") and "Key" not in value
            return {
                k: self._clean(v, [p[1:] for p in paths if p[0] == k], k, k if by_name else near)
                for k, v in value.items()
            }
        return self._text(value, key, name) if isinstance(value, str) else value

    def _text(self, text: str, key: str, name: str) -> str:
        if key in POLICIES:
            return text  # one changed letter could turn a no into a yes
        if key == "CloudTrailEvent":
            return _event(text)
        a_tag = bool(name) and key in ("Value", name)
        if (a_tag or SENTENCES.search(key)) and any(
            f.kind != "pointer" for f in find(text, name if a_tag else "")
        ):
            return TAKEN_OUT
        return without_sure_logins(text)

    def _take_out(self, value: Any, name: str, *, encoded: bool) -> Any:
        if value is None or value == "":
            return value
        if isinstance(value, dict):
            if value.get("taken_out") is True:
                return value  # already done
            return {k: self._take_out(v, k, encoded=encoded) for k, v in value.items()}
        if isinstance(value, list):
            return [self._take_out(v, name, encoded=encoded) for v in value]
        text = str(value)
        return summary(opened(text) if encoded else text, self._key, "" if encoded else name)


def _event(text: str) -> str:
    try:
        event = json.loads(text)
    except ValueError:
        return TAKEN_OUT
    if not isinstance(event, dict):
        return TAKEN_OUT
    return without_sure_logins(json.dumps({k: event[k] for k in OF_AN_EVENT if k in event}))
