"""Turns what boto3 raises while signing in into a text with a next step."""

import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime

from botocore import exceptions as boto
from botocore.exceptions import ClientError

from cloudsentinel.errors import UserProblem

LOGIN_NEEDS = (2, 32, 0)  # the first AWS CLI with `aws login`
GET_CLI = "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
AWS_ACCEPTS = timedelta(minutes=5)  # how wrong a clock may be. AWS says 5 to 15, depending on the service

ENDED = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}
WRONG_KEY = {
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "InvalidSignatureException",
    "UnrecognizedClientException",
    "InvalidAccessKeyId",
    "AuthFailure",
}


@dataclass(frozen=True, slots=True)
class SignIn:
    """What a text needs to know about the sign-in in use."""

    name: str  # the profile, or "" for the keys of this terminal
    command: str | None  # signs in again
    needs_login: bool = False  # `aws login`, which older CLIs don't have

    @property
    def label(self) -> str:
        return self.name or "this terminal"


def sign_in_problem(error: Exception, sign_in: SignIn, now: datetime) -> UserProblem | None:
    """None if it has nothing to do with signing in."""
    if isinstance(error, ClientError):
        return _from_aws(error, sign_in, now)
    who = sign_in.label
    match error:
        case boto.ProfileNotFound():
            return no_profile(who)
        case boto.NoCredentialsError():
            return UserProblem(
                "no_profile", f"There is no sign-in in {who}.", "Sign in in the terminal.", sign_in.command
            )
        case boto.PartialCredentialsError():
            return half_key(who, str(error.kwargs.get("cred_var", "")), sign_in.command)
        case boto.RefreshWithMFAUnsupportedError():
            return UserProblem(
                "mfa_needed",
                f"{who} needs a code from your device.",
                "Sign in once in the terminal. It asks for the code. Then check again.",
                sign_in.command,
            )
        case boto.LoginInsufficientPermissions():
            return UserProblem(
                "role_refused",
                f"The user behind {who} may not use `aws login`.",
                "It needs the permission signin:CreateOAuth2Token. Or choose another profile.",
            )
        case boto.LoginError() | boto.SSOError() | boto.TokenRetrievalError():
            return _ended(sign_in)
        case boto.CredentialRetrievalError():
            # Its own words may hold a key, because they come from another program. So they stay out.
            return UserProblem(
                "signed_out",
                f"The program that signs in {who} failed.",
                "Run it in the terminal to see why. Its line in the AWS config file begins with credential_process.",
            )
        case (
            boto.ConfigParseError()
            | boto.InvalidConfigError()
            | boto.InfiniteLoopConfigError()
            | boto.UnknownCredentialError()
        ):
            return broken_config(who)
    return None


def connection_problem(error: Exception) -> UserProblem | None:
    """Only for the first call. Later, the same error is a hole in the scan and not the end of it."""
    match error:
        case boto.SSLError():
            return UserProblem(
                "offline",
                "This computer doesn't trust the connection to AWS. A company network often puts its own one there.",
                "Ask your IT for the certificate file, and set AWS_CA_BUNDLE to it before you start CloudSentinel.",
            )
        case boto.ProxyConnectionError():
            return UserProblem(
                "offline",
                "The proxy that is set on this computer doesn't answer.",
                "Check HTTPS_PROXY in the terminal, then start CloudSentinel again.",
            )
        case boto.ConnectionError() | boto.HTTPClientError():
            return UserProblem("offline", "Can't reach AWS.", "Check your connection, then check again.")
    return None


def _from_aws(error: ClientError, sign_in: SignIn, now: datetime) -> UserProblem | None:
    code = str(error.response.get("Error", {}).get("Code", ""))
    text = str(error.response.get("Error", {}).get("Message", ""))
    off = clock_is_off(error, now)
    if code == "RequestTimeTooSkewed" or (code in WRONG_KEY | {"RequestExpired"} and off):
        return _wrong_clock(off)
    if code in WRONG_KEY and re.search(r"Signature (expired|not yet current)", text):
        return _wrong_clock(off)
    if code in ENDED:
        return _ended(sign_in)
    if code in WRONG_KEY:
        return UserProblem(
            "wrong_key",
            f"AWS doesn't accept the key of {sign_in.label}. It may be deleted or switched off.",
            "Choose another profile, or put a new key there.",
            sign_in.command,
        )
    # These two are made by boto3 itself while it signs in. Our own calls are never called like this.
    if error.operation_name in {"AssumeRole", "AssumeRoleWithWebIdentity", "GetRoleCredentials"}:
        return UserProblem(
            "role_refused",
            f"AWS didn't let {sign_in.label} take its role.",
            "Check the role's name and who may use it, or choose another profile.",
        )
    return None


def clock_is_off(error: ClientError, now: datetime) -> timedelta | None:
    """How far this computer's clock is from the one of AWS, if that is too far."""
    sent = error.response.get("ResponseMetadata", {}).get("HTTPHeaders", {}).get("date")
    if not sent:
        return None
    try:
        off = abs(now - parsedate_to_datetime(sent))
    except (TypeError, ValueError):
        return None
    return off if off >= AWS_ACCEPTS else None


def _wrong_clock(off: timedelta | None) -> UserProblem:
    much = f"off by {round(off.total_seconds() / 60)} minutes" if off else "wrong"
    return UserProblem(
        "wrong_clock",
        f"Your computer's clock is {much}. AWS refuses calls from a wrong clock.",
        "Set the clock, then check again.",
    )


def _ended(sign_in: SignIn) -> UserProblem:
    do = "Sign in again in the terminal."
    if sign_in.needs_login and (missing := cli_problem()):
        do = missing
    return UserProblem("signed_out", f"The sign-in for {sign_in.label} has ended.", do, sign_in.command)


def no_profile(name: str) -> UserProblem:
    return UserProblem(
        "no_profile", f"There is no profile {name} in the AWS files of this computer.", "Choose another one."
    )


def half_key(name: str, missing: str, command: str | None) -> UserProblem:
    what = {
        "aws_secret_access_key": "a key ID but no secret key",
        "aws_access_key_id": "a secret key but no key ID",
    }.get(missing, f"no {missing or 'complete key'}")
    return UserProblem("half_key", f"The profile {name} has {what}.", "Type both again.", command)


def broken_config(name: str) -> UserProblem:
    return UserProblem(
        "broken_config",
        f"The AWS files on this computer can't be read, or the lines for {name} don't fit together.",
        "Look at ~/.aws/config and ~/.aws/credentials. Choose another profile, or fix those lines.",
    )


# ---- the AWS CLI


def cli_version() -> tuple[int, ...] | None:
    """Asks the program for its version. No AWS call. None if it isn't there."""
    program = shutil.which("aws")
    if program is None:
        return None
    try:
        said = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=20, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = re.search(r"aws-cli/(\d+)\.(\d+)\.(\d+)", said.stdout + said.stderr)
    return tuple(int(n) for n in found.groups()) if found else None


def cli_problem() -> str | None:
    """What to do when `aws login` can't work here."""
    version = cli_version()
    if version is None:
        return f"The AWS CLI isn't on this computer. Get it from {GET_CLI}, then sign in."
    if version < LOGIN_NEEDS:
        have = ".".join(map(str, version))
        return f"Your AWS CLI is {have}, and `aws login` needs 2.32 or newer. Get it from {GET_CLI}, then sign in."
    return None


@dataclass(frozen=True, slots=True)
class Way:
    who: str
    command: str
    note: str | None = None


def ways_to_sign_in() -> list[Way]:
    """For a computer without any sign-in: one command for each kind of account."""
    return [
        Way("You have an AWS account", "aws login --profile lab", cli_problem()),
        Way("Your company uses Identity Center", "aws configure sso --profile work"),
        Way("You have an access key", "aws configure --profile lab"),
    ]
