"""The sign-ins of the AWS CLI on this computer, and AWS clients made from one of them."""

import contextlib
import os
import shlex
import threading
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal, NoReturn

from botocore import exceptions as boto
from botocore.client import BaseClient
from botocore.config import Config
from botocore.configloader import raw_config_parse
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import Session
from botocore.utils import JSONFileCache

from cloudsentinel.aws.problems import (
    SignIn,
    broken_config,
    connection_problem,
    half_key,
    no_profile,
    sign_in_problem,
)
from cloudsentinel.errors import UserProblem

Kind = Literal["login", "sso", "keys", "role", "process", "environment"]

TERMINAL = ""  # the name of "the keys that are set in this terminal". No profile can be called that

# A profile that points to a fake local AWS must not pass for the real one. The type hints don't know this setting yet.
REAL_AWS: dict[str, Any] = {"ignore_configured_endpoint_urls": True}
CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 8},
    connect_timeout=5,
    read_timeout=60,
    max_pool_connections=16,
    user_agent_extra=f"cloudsentinel/{version('cloudsentinel')}",  # so our calls are easy to find in CloudTrail
)
HOME = {"aws": "us-east-1", "aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1"}


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    kind: Kind
    region: str | None


@dataclass(frozen=True, slots=True)
class Region:
    name: str
    on: bool


class NotInCatalogue(Exception):
    """A bug in our code: it wanted to send a call that isn't in the list. It was not sent."""


def profiles() -> list[Profile]:
    """Names and kinds. Looks at which lines a profile has, never at the value of a key."""
    sections, in_credentials = _files()
    found = []
    if os.environ.get("AWS_ACCESS_KEY_ID"):
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        found.append(Profile(TERMINAL, "environment", region))
    for name, lines in sorted(sections.items()):
        if kind := _kind(lines, in_credentials.get(name, set())):
            found.append(Profile(name, kind, lines.get("region")))
    return found


def _files() -> tuple[Mapping[str, Mapping[str, Any]], dict[str, set[str]]]:
    """The profiles of both AWS files together, and which lines come from the credentials file."""
    core = Session()
    try:
        sections = core.full_config.get("profiles", {})
        try:
            credentials = raw_config_parse(core.get_config_variable("credentials_file"))
        except boto.ConfigNotFound:
            credentials = {}
    except boto.ConfigParseError as error:
        raise broken_config("this computer") from error
    return sections, {name: set(lines) for name, lines in credentials.items()}


def _kind(lines: Mapping[str, Any], in_credentials: set[str]) -> Kind | None:
    """What boto3 will use, in its own order. A forgotten old key wins over `aws login`, so we must say "keys" then."""
    key = {"aws_access_key_id", "aws_secret_access_key"}
    if "role_arn" in lines:
        return "role"
    if {"sso_account_id", "sso_role_name"} & set(lines):
        return "sso"
    if key & in_credentials:
        return "keys"
    if "login_session" in lines:
        return "login"
    if "credential_process" in lines:
        return "process"
    return "keys" if key & set(lines) else None


def _command(name: str, sections: Mapping[str, Mapping[str, Any]], kinds: Mapping[str, Kind]) -> str | None:
    """Signs in again. For a role that is the profile behind it, unless the role itself wants a code."""
    seen: set[str] = set()
    while kinds.get(name) == "role" and name not in seen:
        seen.add(name)
        if "mfa_serial" in sections[name]:
            return f"aws sts get-caller-identity --profile {shlex.quote(name)}"
        name = sections[name].get("source_profile", "")
    at = f"--profile {shlex.quote(name)}"
    match kinds.get(name):
        case "login":
            return f"aws login {at}"
        case "sso":
            return f"aws sso login {at}"
        case "keys":
            return f"aws configure {at}"
    return None


class _CliCache(dict[str, Any]):
    """Role sign-ins that the AWS CLI already made. We read its files, and keep our own in memory only."""

    def __init__(self) -> None:
        super().__init__()
        self._files = JSONFileCache(str(Path.home() / ".aws" / "cli" / "cache"))

    def __contains__(self, key: object) -> bool:
        return super().__contains__(key) or (isinstance(key, str) and key in self._files)

    def __missing__(self, key: str) -> Any:
        return self._files[key]


def _no_questions(_: str) -> NoReturn:
    """boto3 would ask for the code in the terminal and wait there for ever."""
    raise boto.RefreshWithMFAUnsupportedError


class AwsSession:
    """One sign-in. Its clients refuse every call that isn't in `calls`, before anything is sent."""

    def __init__(self, core: Session, sign_in: SignIn, region: str | None, calls: Collection[str]) -> None:
        self.sign_in = sign_in
        self.region = region
        self._core = core
        self._calls = calls
        self._clients: dict[tuple[str, str], BaseClient] = {}
        self._lock = threading.Lock()  # making clients isn't safe from several threads, using them is

    @classmethod
    def open(cls, profile: str, calls: Collection[str]) -> "AwsSession":
        """Reads the AWS files only. Whether AWS accepts the sign-in shows with the first call."""
        known = {p.name: p for p in profiles()}
        if profile not in known:
            raise no_profile(profile or "for this terminal")
        sections, _ = _files()
        command = _command(profile, sections, {p.name: p.kind for p in known.values()})
        lines = sections.get(profile, {})
        if "aws_secret_access_key" in lines and "aws_access_key_id" not in lines:
            raise half_key(profile, "aws_access_key_id", command)

        core = Session(profile=profile or None)
        core.set_default_client_config(Config(**REAL_AWS))  # for our clients, and for those that take roles
        chain = core.get_component("credential_provider")
        for elsewhere in ("ec2-credentials-file", "boto-config", "container-role", "iam-role"):
            # a profile without a sign-in must say so, and not use the role of this machine
            chain.remove(elsewhere)
        role = chain.get_provider("assume-role")
        role.cache = _CliCache()
        role._prompter = _no_questions
        sign_in = SignIn(profile, command, needs_login=bool(command and command.startswith("aws login")))
        return cls(core, sign_in, known[profile].region, calls)

    def client(self, service: str, region: str) -> BaseClient:
        """One per service and region, used again."""
        with self._lock:
            if (service, region) not in self._clients:
                client = self._core.create_client(service, region_name=region, config=CONFIG)
                client.meta.events.register("provide-client-params", self._guard(service))
                self._clients[service, region] = client
            return self._clients[service, region]

    def _guard(self, service: str) -> Any:
        def check(model: Any, **_: Any) -> None:
            if f"{service}:{model.name}" not in self._calls:
                raise NotInCatalogue(f"{service}:{model.name}")

        return check

    def home(self, service: str = "sts") -> str:
        """The region for calls that are the same everywhere."""
        partition = "aws"
        if self.region:
            with contextlib.suppress(boto.UnknownRegionError):
                partition = self._core.get_partition_for_region(self.region)
        if service == "globalaccelerator" and partition == "aws":
            return "us-west-2"  # it only answers there
        return HOME.get(partition, self.region or HOME["aws"])

    def offers(self, service: str, region: str) -> bool:
        """Does boto3 know this service there? Its list has gaps, so a "no" proves nothing by itself."""
        try:
            partition = self._core.get_partition_for_region(region)
        except boto.UnknownRegionError:
            return False
        return region in self._core.get_available_regions(service, partition)

    def regions(self, now: datetime) -> list[Region] | None:
        """Every region of this account, on or off. None if this sign-in may not list them."""
        try:
            ec2: Any = self.client("ec2", self.home())
            found = ec2.describe_regions(AllRegions=True)["Regions"]
        except (BotoCoreError, ClientError) as error:
            if problem := self.problem(error, now):
                raise problem from error
            return None
        return sorted(
            (Region(r["RegionName"], r.get("OptInStatus") != "not-opted-in") for r in found),
            key=lambda r: r.name,
        )

    def problem(self, error: Exception, now: datetime, *, first: bool = True) -> UserProblem | None:
        """What to tell the person, if this is about signing in or, on the first calls, about the connection."""
        found = sign_in_problem(error, self.sign_in, now)
        return found or (connection_problem(error) if first else None)
