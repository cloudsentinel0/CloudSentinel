"""What an AWS error means. Mixing these up would turn "we couldn't look" into "there is nothing"."""

from datetime import timedelta

import pytest
from botocore import exceptions as boto
from botocore.exceptions import ClientError
from fake_aws import FakeAws, FakeTime

from cloudsentinel.aws.problems import connection_problem
from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.asks import Ask, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.errors import LONGEST, Outcome, classify, readable, shorten
from cloudsentinel.collect.reader import LiveReader
from cloudsentinel.collect.refusals import advice, refused_by
from cloudsentinel.errors import UserProblem

VPCS = call("ec2", "DescribeVpcs")
POLICY = call("s3", "GetBucketPolicy")


def aws_says(code: str, text: str = "", status: int = 400, operation: str = "DescribeVpcs") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": text}, "ResponseMetadata": {"HTTPStatusCode": status}},  # type: ignore[typeddict-item]
        operation,
    )


def sort(
    error: Exception, name: str = "ec2:DescribeVpcs", on: bool | None = True, there: bool = True
) -> Outcome:
    return classify(error, call(*name.split(":")), region_on=on, in_region=there, signing_in=lambda _: None)


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("AccessDenied", Status.DENIED),
        ("UnauthorizedOperation", Status.DENIED),
        ("AuthorizationError", Status.DENIED),
        ("Throttling", Status.THROTTLED),
        ("RequestLimitExceeded", Status.THROTTLED),
        ("SlowDown", Status.THROTTLED),
        ("OptInRequired", Status.REGION_OFF),
        ("InvalidParameterValue", Status.FAILED),
        ("NoSuchBucket", Status.FAILED),
    ],
)
def test_codes(code: str, status: Status) -> None:
    assert sort(aws_says(code)).status is status


@pytest.mark.parametrize(
    ("number", "status"),
    [
        (403, Status.DENIED),
        (429, Status.THROTTLED),
        (500, Status.TIMEOUT),
        (503, Status.TIMEOUT),
        (400, Status.FAILED),
    ],
)
def test_a_code_that_nobody_knows(number: int, status: Status) -> None:
    assert sort(aws_says("Surprise", status=number)).status is status


@pytest.mark.row(16)
def test_no_bucket_policy_is_knowledge() -> None:
    found = sort(
        aws_says("NoSuchBucketPolicy", "The bucket policy does not exist", 404), "s3:GetBucketPolicy"
    )
    assert found.status is Status.NONE


@pytest.mark.row(17)
def test_the_same_code_on_another_call_is_not_knowledge() -> None:
    assert sort(aws_says("NoSuchBucketPolicy", status=404)).status is Status.FAILED
    assert sort(aws_says("NoSuchEntity", status=404), "iam:GetRole").status is Status.NONE
    assert sort(aws_says("NoSuchEntity", status=404), "iam:GetPolicy").status is Status.FAILED


ORGANIZATION = "not authorized to perform: ec2:DescribeVpcs with an explicit deny in a service control policy"


@pytest.mark.row(15)
def test_the_organization_refuses() -> None:
    found = sort(aws_says("UnauthorizedOperation", ORGANIZATION, 403))
    assert found.status is Status.DENIED
    assert refused_by(found.text) == "organization"
    help_text = advice(found.status, found.text, VPCS)
    assert help_text is not None
    assert "organization" in help_text
    assert "Add the permission" not in help_text


@pytest.mark.parametrize(
    ("text", "who", "words"),
    [
        ("because no resource control policy allows", "organization", "won't help"),
        ("because no permissions boundary allows the action", "boundary", "ec2:DescribeVpcs"),
        ("because no session policy allows the action", "session", "ec2:DescribeVpcs"),
        ("because no VPC endpoint policy allows the action", "network", "private connection"),
        ("because no identity-based policy allows the action", None, "Add the permission ec2:DescribeVpcs"),
        ("", None, "Add the permission ec2:DescribeVpcs"),
    ],
)
def test_who_refused(text: str, who: str | None, words: str) -> None:
    assert refused_by(text) == who
    assert words in (advice(Status.DENIED, text, VPCS) or "")


def test_advice_names_the_permission_and_not_the_call() -> None:
    policy = call("s3control", "GetPublicAccessBlock")
    assert "s3:GetAccountPublicAccessBlock" in (advice(Status.DENIED, None, policy) or "")
    assert advice(Status.FAILED, None, policy) is None


@pytest.mark.row(24)
def test_the_region_is_switched_off() -> None:
    assert sort(aws_says("OptInRequired")).status is Status.REGION_OFF
    assert sort(aws_says("AuthFailure", status=401), on=False).status is Status.REGION_OFF
    assert sort(aws_says("UnrecognizedClientException"), on=False).status is Status.REGION_OFF
    assert "can't see" in (advice(Status.REGION_OFF, None, VPCS) or "")


def test_nobody_knows_whether_the_region_is_on() -> None:
    """The key or the region: we can't tell. So we neither stop the scan nor say "refused"."""
    assert sort(aws_says("AuthFailure", status=401), on=None).status is Status.FAILED


@pytest.mark.row(25)
def test_the_service_does_not_exist_here() -> None:
    nowhere = boto.EndpointConnectionError(endpoint_url="https://vpc-lattice.mars.amazonaws.com")
    assert sort(nowhere, there=False).status is Status.UNSUPPORTED
    assert sort(nowhere, there=True).status is Status.TIMEOUT  # it does exist, so this is our connection
    assert sort(boto.EndpointProviderError(msg="no")).status is Status.UNSUPPORTED
    assert "doesn't offer" in (advice(Status.UNSUPPORTED, None, VPCS) or "")


@pytest.mark.row(38)
@pytest.mark.parametrize(
    "error",
    [
        boto.ReadTimeoutError(endpoint_url="x"),
        boto.ConnectTimeoutError(endpoint_url="x"),
        boto.EndpointConnectionError(endpoint_url="x"),
        boto.ConnectionClosedError(endpoint_url="x"),
        boto.ProxyConnectionError(proxy_url="x"),
        boto.SSLError(endpoint_url="x", error="y"),
    ],
)
def test_no_answer_in_the_middle_of_a_scan(error: Exception) -> None:
    assert sort(error).status is Status.TIMEOUT


@pytest.mark.row(12)
@pytest.mark.parametrize(
    ("error", "words"),
    [
        (boto.EndpointConnectionError(endpoint_url="x"), "Can't reach AWS"),
        (boto.ConnectTimeoutError(endpoint_url="x"), "Can't reach AWS"),
        (boto.ProxyConnectionError(proxy_url="http://user:hunter2@proxy"), "proxy"),
        (boto.SSLError(endpoint_url="x", error="self-signed certificate"), "doesn't trust the connection"),
    ],
)
def test_no_connection_at_the_start(error: Exception, words: str) -> None:
    problem = connection_problem(error)
    assert problem is not None
    assert problem.code == "offline"
    assert words in problem.what
    assert "hunter2" not in f"{problem.what} {problem.do}"


def test_the_sign_in_ends(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    for _ in range(
        2
    ):  # once more, because boto3 may have got a new sign-in. Not nine times, as it would by itself
        aws.ec2_error("ExpiredToken", "The security token included in the request is expired")
    with pytest.raises(UserProblem) as stopped:
        reader.read(Ask.make("ec2", "DescribeVpcs", "us-east-1"), time.stop)
    assert stopped.value.code == "signed_out"


def test_a_key_is_deleted_in_the_middle(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    aws.ec2_error("AuthFailure", "AWS was not able to validate the provided access credentials", 401)
    with pytest.raises(UserProblem) as stopped:
        reader.read(Ask.make("ec2", "DescribeVpcs", "us-east-1"), time.stop)
    assert stopped.value.code == "wrong_key"


def test_the_clock_is_wrong(session: AwsSession, time: FakeTime) -> None:
    late = aws_says("RequestTimeTooSkewed")
    problem = session.problem(late, time.now() + timedelta(hours=1), first=False)
    assert problem is not None
    assert problem.code == "wrong_clock"


def test_long_texts() -> None:
    refused = "You are not authorized. Encoded authorization failure message: " + "x" * 2000
    assert readable(refused) == "You are not authorized."
    assert len(shorten("y" * 5000)) == LONGEST
