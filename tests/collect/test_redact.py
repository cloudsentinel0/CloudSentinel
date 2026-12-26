"""No login may reach the disk. Everything else must stay exactly as AWS said it."""

import gzip
import json
import re
import time as real_time
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from botocore import exceptions as boto
from botocore.session import Session
from fake_aws import FakeAws, FakeTime
from planted import (
    GITHUB,
    KEY_ID,
    PEM,
    PEM_BODY,
    SECRET,
    SLACK,
    ZIPPED,
    b64,
    left,
    mail,
    password,
    script,
    secrets_everywhere,
)
from saved import load as load_account
from saved import names

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import load
from cloudsentinel.collect.logins import MOST_FOUND, MOST_TEXT, find, fingerprint, opened, without_logins
from cloudsentinel.collect.reader import LiveReader
from cloudsentinel.collect.redact import FREE_TEXT, POLICIES, TAKEN_OUT, VERSION, Redactor
from cloudsentinel.store.db import open_store
from cloudsentinel.store.replies import save_reply, start_scan

KEY = b"test-key"
IA = "ec2:DescribeInstanceAttribute"
P = [password(n) for n in range(20)]
WINDOWS = f"$AdminPassword = '{P[10]}'"


def clean(call: str, content: dict[str, Any]) -> Any:
    return Redactor(KEY).content(call, content)


def found(content: dict[str, Any]) -> list[dict[str, Any]]:
    logins: list[dict[str, Any]] = clean(IA, content)["UserData"]["Value"]["found"]
    return logins


@pytest.mark.row(41)
@pytest.mark.parametrize(
    ("text", "logins", "kinds"),
    [
        (
            f"export AWS_ACCESS_KEY_ID={KEY_ID}\nexport X={SECRET}",
            [KEY_ID, SECRET],
            {"aws_key", "aws_secret"},
        ),
        (f"DATABASE_URL=postgres://admin:{P[0]}@db.example.internal:5432/app", [P[0]], {"url_with_password"}),
        (f"password: '{P[1]}'", [P[1]], {"password"}),
        (f'{{"db_password": "{P[2]}"}}', [P[2]], {"password"}),
        (json.dumps(json.dumps({"db_password": P[2]})), [P[2]], {"password"}),
        (f'DB_PASSWORD="two words {P[4]}"', [P[4], "two words"], {"password"}),
        (f"cat > key.pem <<EOF\n{PEM}\nEOF", [PEM_BODY], {"private_key"}),
        (PEM.split("-----END")[0], [PEM_BODY], {"private_key"}),
        (f"git clone https://{GITHUB}@github.com/a/b", [GITHUB], {"token"}),
        (f"curl -H 'Authorization: Bearer {SLACK}'", [SLACK], {"token"}),
        (f"mysql -h db -u root -p{P[5]} app", [P[5]], {"password"}),
        (f"curl -u admin:{P[6]} https://x", [P[6]], {"password"}),
        (f"tool --db-password {P[0]} --api-key '{P[1]}'", P[:2], {"password"}),
        (f"requirepass {P[2]}", [P[2]], {"password"}),
        (f"pwd: {P[3]}", [P[3]], {"password"}),
        (ZIPPED, [password(90)], {"password"}),
        (mail(f"#!/bin/bash\nAPI_KEY={P[8]}", "#cloud-config\nruncmd: [ls]"), [P[8]], {"password"}),
        (f'<powershell>\r\n$password = "{P[9]}"\r\n</powershell>', [P[9]], {"password"}),
        (WINDOWS.encode("utf-16"), [P[10]], {"password"}),
        (WINDOWS.encode("utf-16-le"), [P[10]], {"password"}),
        (b"\xfe\xff" + WINDOWS.encode("utf-16-be"), [P[10]], {"password"}),
    ],
    ids=lambda value: " ".join(sorted(value)) if isinstance(value, set) else "",
)
def test_start_scripts(text: str | bytes, logins: list[str], kinds: set[str]) -> None:
    out = clean(IA, script(text))
    assert not [login for login in logins if left(login, json.dumps(out))]
    assert {f["kind"] for f in out["UserData"]["Value"]["found"]} >= kinds
    assert out["InstanceId"] == "i-0a"


@pytest.mark.row(41)
def test_what_stays_of_a_start_script() -> None:
    text = f"#!/bin/bash\nDATABASE_URL=postgres://admin:{P[0]}@db.internal:5432/app\nK={KEY_ID}\n"
    value = clean(IA, script(text))["UserData"]["Value"]
    assert set(value) == {"taken_out", "characters", "fingerprint", "found"}
    assert value["characters"] == len(text)
    assert value["found"] == [
        {
            "kind": "url_with_password",
            "line": 2,
            "name": "DATABASE_URL",
            "hint": "postgres://admin@db.internal:5432/app",
            "fingerprint": fingerprint(KEY, P[0]),
        },
        {
            "kind": "aws_key",
            "line": 3,
            "name": "K",
            "hint": f"AKIA…{KEY_ID[-4:]}",
            "fingerprint": fingerprint(KEY, KEY_ID),
        },
    ]


def test_a_hint_never_holds_a_login() -> None:
    text = (
        f"git clone https://{GITHUB}:x-oauth@github.com/a\nhttps://{KEY_ID}:{P[1]}@x.example.com/hook/{P[2]}"
    )
    hints = " ".join(f.get("hint", "") for f in found(script(text)) if f["kind"] == "url_with_password")
    assert "github.com" in hints
    assert not [login for login in (GITHUB, KEY_ID, P[1], P[2]) if login in hints]


def test_the_same_login_has_the_same_fingerprint_everywhere() -> None:
    one, two = found(script(f"key {KEY_ID}"))[0], found(script(f"\n\nother text {KEY_ID} here"))[0]
    assert one["fingerprint"] == two["fingerprint"] == fingerprint(KEY, KEY_ID)
    assert fingerprint(b"another key", KEY_ID) != one["fingerprint"]


@pytest.mark.row(42)
def test_variables_of_a_function() -> None:
    variables = {
        "DB_PASSWORD": P[11],
        "STAGE": "prod",
        "HOOK": f"https://hooks:{P[12]}@x.example.com",
        "NONE": "",
    }
    out = clean("lambda:ListFunctions", {"Functions": [{"Environment": {"Variables": variables}}]})
    text = json.dumps(out)
    assert not [login for login in P[11:13] if left(login, text)]
    assert "prod" not in text  # no value stays, or a login we don't recognise would stay too
    seen = out["Functions"][0]["Environment"]["Variables"]
    assert list(seen) == list(variables)
    assert [f["name"] for f in seen["DB_PASSWORD"]["found"]] == ["DB_PASSWORD"]
    assert seen["STAGE"]["found"] == []


@pytest.mark.row(42)
def test_stack_tag_and_description() -> None:
    stack = {
        "Parameters": [{"ParameterKey": "MasterPassword", "ParameterValue": P[14]}],
        "Outputs": [{"OutputKey": "Url", "OutputValue": f"redis://:{P[15]}@c:6379"}],
        "Tags": [{"Key": "root-password", "Value": P[17]}, {"Key": "Name", "Value": "web"}],
        "Description": f"see mysql://a:{P[18]}@h/x",
    }
    out = clean("cloudformation:DescribeStacks", {"Stacks": [stack]})["Stacks"][0]
    assert not [login for login in P[14:19] if left(login, json.dumps(out))]
    assert out["Parameters"][0]["ParameterKey"] == "MasterPassword"
    assert out["Parameters"][0]["ParameterValue"]["found"][0]["kind"] == "password"
    assert out["Tags"] == [{"Key": "root-password", "Value": TAKEN_OUT}, {"Key": "Name", "Value": "web"}]
    assert out["Description"] == TAKEN_OUT


@pytest.mark.row(42)
def test_tags_as_a_map() -> None:
    items = [{"Tags": {"api-key": P[1], "team": "web", "note": f"password={P[2]}"}}]
    assert clean("apigatewayv2:GetVpcLinks", {"Items": items}) == {
        "Items": [{"Tags": {"api-key": TAKEN_OUT, "team": "web", "note": TAKEN_OUT}}]
    }


@pytest.mark.row(42)
def test_the_secret_header_between_a_site_and_its_load_balancer() -> None:
    config = {"HttpHeaderName": "X-Origin-Verify", "Values": [P[1]]}
    rules = {"Rules": [{"Conditions": [{"Field": "http-header", "HttpHeaderConfig": config}]}]}
    header = {"HeaderName": "X-Origin-Verify", "HeaderValue": P[1]}
    site = {"DistributionConfig": {"Origins": {"Items": [{"CustomHeaders": {"Items": [header]}}]}}}
    at_the_door = clean("elbv2:DescribeRules", rules)["Rules"][0]["Conditions"][0]["HttpHeaderConfig"]
    at_the_site = clean("cloudfront:GetDistributionConfig", site)
    sent = at_the_site["DistributionConfig"]["Origins"]["Items"][0]["CustomHeaders"]["Items"][0]
    assert not left(P[1], json.dumps([at_the_door, at_the_site]))
    assert at_the_door["HttpHeaderName"] == "X-Origin-Verify"
    assert (
        at_the_door["Values"][0]["fingerprint"] == sent["HeaderValue"]["fingerprint"]
    )  # so we see that they match


@pytest.mark.row(42)
@pytest.mark.row(43)
def test_logins_in_every_place(data_folder: Path, now: datetime) -> None:
    """From the reply to the disk: then every byte of the data folder is searched."""
    replies, planted = secrets_everywhere(now)
    before = json.dumps([[r.content, r.error_text] for r in replies])
    assert all(left(login, before) or left(login, _scripts(replies)) for login in planted)
    store = open_store(data_folder, now)
    scan = start_scan(
        store,
        account="aws:111122223333",
        service="ec2",
        region="us-east-1",
        caller_arn="arn",
        redactor_version=VERSION,
        now=now,
    )
    for reply in replies:
        save_reply(store, scan, Redactor(KEY).reply(reply))
    store.close()
    files = [f for f in data_folder.rglob("*") if f.is_file()]
    on_disk = "\n".join(
        (gzip.decompress(f.read_bytes()) if f.suffix == ".gz" else f.read_bytes()).decode("utf-8", "replace")
        for f in files
    )
    assert "MasterPassword" in on_disk
    assert "proxy.example.com" in on_disk
    assert [login for login in planted if left(login, on_disk)] == []
    assert before == json.dumps([[r.content, r.error_text] for r in replies])  # what came in isn't changed


def _scripts(replies: list[Reply]) -> str:
    """The start scripts in these replies, as text."""
    values = re.findall(
        r'"(?:UserData|Value)": "([A-Za-z0-9+/=]{12,})"', json.dumps([r.content for r in replies])
    )
    return "\n".join(opened(v) for v in values)


@pytest.mark.row(43)
def test_logins_in_error_texts() -> None:
    text = without_logins(
        f"cannot reach http://me:{P[1]}@proxy.example.com, password={P[2]}, see arn:aws:ssm:x:1:p"
    )
    assert (
        text
        == "cannot reach http://me:[taken out]@proxy.example.com, password=[taken out], see arn:aws:ssm:x:1:p"
    )


@pytest.mark.row(43)
def test_the_reader_takes_logins_out(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    ask = Ask.make("ec2", "DescribeInstanceAttribute", "us-east-1", InstanceId="i-0a")
    data = b64(f"password={P[3]}")
    aws.say(f"<R><instanceId>i-0a</instanceId><userData><value>{data}</value></userData></R>")
    reply = reader.read(ask, time.stop)
    assert reply.status is Status.OK
    assert reply.content is not None
    assert reply.content["UserData"]["Value"]["found"][0]["kind"] == "password"
    assert not left(P[3], json.dumps(reply.content))
    for _ in range(9):
        aws.fail(boto.ProxyConnectionError(proxy_url=f"http://me:{P[4]}@proxy"))
    reply = reader.read(ask, time.stop)
    assert reply.status is Status.TIMEOUT
    assert "proxy" in (reply.error_text or "")
    assert P[4] not in (reply.error_text or "")


def test_a_login_at_the_end_of_a_long_error_text(reader: LiveReader, aws: FakeAws, time: FakeTime) -> None:
    """Cutting the text first would leave half a token, which nothing recognises any more."""
    aws.ec2_error("InvalidParameterValue", "x" * 579 + " " + GITHUB)
    reply = reader.read(Ask.make("ec2", "DescribeVpcs", "us-east-1"), time.stop)
    assert GITHUB[:10] not in (reply.error_text or "")


@pytest.mark.row(44)
@pytest.mark.parametrize(
    "line",
    [
        'echo "password policy: $PASSWORD"',
        "DB_PASSWORD=${DB_PASSWORD}",
        "TOKEN=$(curl -X PUT http://169.254.169.254/latest/api/token)",
        'curl -H "X-aws-ec2-metadata-token-ttl-seconds: 21600"',
        'curl -H "X-aws-ec2-metadata-token: $TOKEN"',
        "SECRET=<your-secret>",
        "postgres://app:$DB_PASS@db/app",
        "postgres://app:<password>@db/app",
        "password=changeme",
        "password: ********",
        "TOKEN_URL=https://login.example.com/oauth",
        "SECRET_NAME=prod/db",
        "PWD=/home/app",
        "# the secret is in the vault, password rotation is on",
        "passwd root",
        "mkdir -p /opt/app",
        "ssh -p2222 host",
        "mysql --version",
        "commit 3f786850e387550fdab836ed7e6dc881de23001b",
    ],
)
def test_not_a_login(line: str) -> None:
    assert find(line) == []


@pytest.mark.row(45)
def test_a_link_to_a_secret_store() -> None:
    arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf"
    links = found(script(f"DB=$(aws secretsmanager get-secret-value --secret-id {arn})"))
    assert [(f["kind"], f["hint"]) for f in links] == [("pointer", arn)]
    assert [f.kind for f in find("{{resolve:ssm:/prod/db:1}}", "DB_PASSWORD")] == ["pointer"]
    tags = {"Tags": [{"Key": "secret-ref", "Value": arn}, {"Key": "password", "Value": ""}]}
    assert clean("ec2:DescribeInstances", tags) == tags


@pytest.mark.row(46)
def test_a_zip_bomb() -> None:
    bomb = gzip.compress(b"0" * 60_000_000)
    assert clean(IA, script(bomb))["UserData"]["Value"]["characters"] == MOST_TEXT
    assert len(opened(b64(mail(*["a" * 300_000] * 9)))) <= MOST_TEXT


@pytest.mark.row(46)
@pytest.mark.parametrize(
    "piece",
    ["mysql ", "password=abcdef\n", "-----BEGIN PRIVATE KEY-----", "a://b:", "AKIA", "token", "A" * 40 + " "],
)
def test_text_made_to_be_slow(piece: str) -> None:
    began = real_time.perf_counter()
    out = clean(IA, script(gzip.compress((piece * (MOST_TEXT // len(piece))).encode())))["UserData"]["Value"]
    assert len(out["found"]) <= MOST_FOUND
    assert real_time.perf_counter() - began < 10  # about one second. Without limits it would be hours


def test_more_logins_than_we_list() -> None:
    value = clean(IA, script("".join(f"password={password(n)}\n" for n in range(300))))["UserData"]["Value"]
    assert (len(value["found"]), value["more"]) == (MOST_FOUND, True)


def test_a_broken_script() -> None:
    assert clean(IA, script(b"\x1f\x8bnot really zipped"))["UserData"]["Value"]["found"] == []
    odd = {"UserData": {"Value": f"not base64! password={P[1]}"}}
    assert clean(IA, odd)["UserData"]["Value"]["found"][0]["kind"] == "password"
    assert clean(IA, {"UserData": {}}) == {"UserData": {}}


@pytest.mark.row(47)
@pytest.mark.parametrize("call", ["s3:GetBucketPolicy", "iam:GetAccountAuthorizationDetails"])
def test_policies_are_never_changed(call: str) -> None:
    odd = f"https://me:{P[1]}@x.example.com password={P[2]} {GITHUB}"
    policy = {"Statement": [{"Effect": "Allow", "Condition": {"StringEquals": {"aws:Referer": odd}}}]}
    for content in (
        {"Policy": json.dumps(policy)},
        {"Policy": f"broken {odd}"},
        {"RoleDetailList": [{"RolePolicyList": [{"PolicyName": "p", "PolicyDocument": policy}]}]},
    ):
        assert clean(call, content) == content


def test_key_ids_that_aws_lists_stay() -> None:
    """The ID isn't the secret half, and we need it to ask when a key was last used."""
    content = {"AccessKeyMetadata": [{"UserName": "app", "AccessKeyId": KEY_ID, "Status": "Active"}]}
    assert clean("iam:ListAccessKeys", content) == content


def test_of_an_event_only_who_and_with_what() -> None:
    event = {"userAgent": "Terraform/1.9", "eventName": "x", "requestParameters": {"a": "b"}}
    out = clean("cloudtrail:LookupEvents", {"Events": [{"CloudTrailEvent": json.dumps(event)}]})
    assert json.loads(out["Events"][0]["CloudTrailEvent"]) == {"userAgent": "Terraform/1.9", "eventName": "x"}
    for odd in ("not json", "[]"):
        out = clean("cloudtrail:LookupEvents", {"Events": [{"CloudTrailEvent": odd}]})
        assert out["Events"][0]["CloudTrailEvent"] == TAKEN_OUT


@pytest.mark.parametrize("name", names())
def test_a_saved_account_stays_as_it_is(name: str) -> None:
    """Nothing in it is a login, so nothing may change. Cleaning twice changes nothing either."""
    for reply in load_account(name):
        assert Redactor(KEY).reply(reply) == reply


def test_cleaning_twice(now: datetime) -> None:
    for reply in secrets_everywhere(now)[0]:
        once = Redactor(KEY).reply(reply)
        assert Redactor(KEY).reply(once) == once


# ---- does our list of places still fit AWS?


def _fields(shape: Any, path: str = "", seen: frozenset[str] = frozenset()) -> list[tuple[str, Any]]:
    """Every text field of a reply. Lists are not named, as in FREE_TEXT."""
    if shape is None or shape.name in seen:
        return []
    inside = seen | {shape.name}
    if shape.type_name == "structure":
        return [f for k, m in shape.members.items() for f in _fields(m, f"{path}.{k}".strip("."), inside)]
    if shape.type_name == "list":
        return _fields(shape.member, path, inside)
    if shape.type_name == "map":
        return _fields(shape.value, path, inside)
    return [(path, shape)] if shape.type_name in ("string", "blob") else []


def _all_fields() -> list[tuple[str, str, Any]]:
    session = Session()
    return [
        (call.name, path, shape)
        for call in load().values()
        for path, shape in _fields(
            session.get_service_model(call.service).operation_model(call.operation).output_shape
        )
    ]


def test_every_place_in_our_list_exists() -> None:
    there = {(call, path) for call, path, _ in _all_fields()}
    for call, paths in FREE_TEXT.items():
        assert not [p for p in paths if (call, p) not in there]


def test_every_field_that_aws_calls_sensitive_is_decided() -> None:
    """A new version of boto3 can bring new ones. Then this fails, and somebody has to look."""
    harmless = {
        "MasterAccountEmail",
        "KMSMasterKeyID",
        "IPAddress",
        "Comment",
        "Message",
    }  # the last two are sentences
    sensitive = {(c, p) for c, p, shape in _all_fields() if shape.metadata.get("sensitive")}
    assert sensitive
    open_ones = {
        (c, p) for c, p in sensitive if p not in FREE_TEXT.get(c, ()) and p.split(".")[-1] not in harmless
    }
    assert open_ones == set()


def test_every_policy_field_is_known() -> None:
    policies = {
        path.split(".")[-1]
        for _, path, shape in _all_fields()
        if re.search(
            r"(?i)(policydocument|policytext|policycontent|resourcepolicy|^policy|policytype)", shape.name
        )
        or path.split(".")[-1] in {"Policy", "PolicyDocument", "PolicyText"}
    }
    names_of_policies = {p for p in policies if re.search(r"(Policy|Document|Text|Content)$", p)}
    assert names_of_policies - {"SslPolicy"} <= POLICIES
    assert names_of_policies
