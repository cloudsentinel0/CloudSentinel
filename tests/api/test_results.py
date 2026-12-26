"""Results, proofs, marks and files over the API."""

import re

import pytest
from fastapi.testclient import TestClient
from results import finish
from served import ACCOUNT, START, Served
from variants import BACKUPS, CUSTOMERS, SERVER, Copy, block_public, both, lab, open_ports

from cloudsentinel.api.routes.export import as_markdown, plain
from cloudsentinel.collect.asks import Reply, Status
from cloudsentinel.engine.result import Result

HOME = f"/api/accounts/{ACCOUNT}"
HERE = {"region": "us-east-1"}
BUCKET = f"arn:aws:s3:::{BACKUPS}"


@pytest.fixture
def scanned(served: Served, client: TestClient) -> TestClient:
    return after(served, client, lab())


def after(served: Served, client: TestClient, account: Copy) -> TestClient:
    served.aws.replies = list(account.replies.values())
    assert client.post("/api/scans", json=START).status_code == 202
    served.finish()
    return client


def test_the_overview(scanned: TestClient) -> None:
    found = scanned.get(f"{HOME}/result", params=HERE).json()
    assert (found["complete"], found["notices"], len(found["paths"])) == (True, [], 3)
    (server,) = found["servers"]
    assert (server["id"], server["state"], server["title"]) == (
        "i-0a1b2c3d4e5f60001",
        "path",
        "Two ways to your data",
    )
    assert "steps" not in server
    assert {p["steps"] for p in found["paths"]} == {1, 3}
    assert {p["through_server"] for p in found["paths"]} == {None, server["id"]}


def test_a_server_and_a_path(scanned: TestClient) -> None:
    page = scanned.get(f"{HOME}/servers/{SERVER.rpartition('/')[2]}").json()
    assert page["server"]["thing"]["id"] == SERVER
    assert len(page["paths"]) == 2
    key = page["paths"][0]["path_key"]
    path = scanned.get(f"{HOME}/paths/{key}").json()
    assert path["paths"] == [page["paths"][0]]
    assert (path["gone"], len(path["history"])) == (None, 1)


def test_a_path_that_is_gone_still_answers(served: Served, scanned: TestClient) -> None:
    """Somebody may have kept the link."""
    server = scanned.get(f"{HOME}/result", params=HERE).json()["servers"][0]
    after(served, scanned, lab(open_ports()))
    page = scanned.get(f"{HOME}/paths/{server['paths'][0]}").json()
    assert page["gone"].startswith("The newest result doesn't show it any more. It was last seen on ")
    assert len(page["paths"]) == 1


@pytest.mark.row(165)
@pytest.mark.parametrize(
    "address",
    [
        "/api/accounts/aws:000000000000/result?region=us-east-1",
        f"{HOME}/result?region=eu-west-1",
        "/api/accounts/x/servers/i-0a1b2c3d4e5f60001",
        f"{HOME}/servers/i-0",
        f"{HOME}/servers/i-0a1b2c3d4e5f60001?region=eu-west-1",
        f"{HOME}/paths/0000",
        "/api/accounts/aws:000000000000/export?region=us-east-1",
        "/api/replies/999999",
    ],
)
def test_nothing_there(scanned: TestClient, address: str) -> None:
    reply = scanned.get(address)
    assert reply.status_code == 404
    assert reply.json()["code"] in ("not_found", "no_result")
    assert reply.json()["do"]


# ---- proofs


def test_every_proof_of_a_path_can_be_opened(scanned: TestClient) -> None:
    whole = Result.model_validate_json(scanned.get(f"{HOME}/export", params=HERE).content)
    proofs = {
        (p.reply_id, p.ask, p.pointer)
        for path in whole.paths
        for step in path.steps
        for check in step.checks
        for p in check.proofs
    }
    assert len(proofs) > 5
    for number, ask, pointer in proofs:
        piece = scanned.get(f"/api/replies/{number}", params={"pointer": pointer}).json()
        assert piece["ask"] == ask
        assert piece["found"] is not None


@pytest.mark.parametrize(
    "pointer", ["x", "/x", "/Buckets/99", "/Buckets/-1", "/Buckets/٣", "/Buckets/0/Name/x"]
)
def test_a_place_that_is_not_there(scanned: TestClient, pointer: str) -> None:
    pieces = [scanned.get(f"/api/replies/{n}").json() for n in range(1, 60)]
    number = next(p["id"] for p in pieces if p.get("ask", "").startswith("s3 ListBuckets"))
    assert scanned.get(f"/api/replies/{number}", params={"pointer": "/Buckets/0/Name"}).status_code == 200
    assert scanned.get(f"/api/replies/{number}", params={"pointer": pointer}).status_code == 404


def test_strange_numbers(scanned: TestClient) -> None:
    for number in ("0", "-1", "x", str(2**63)):
        assert scanned.get(f"/api/replies/{number}").status_code in (400, 404, 422)


def test_a_huge_piece_is_not_sent(
    served: Served, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cloudsentinel.api.routes.replies.MOST", 50)
    after(served, client, lab())
    pieces = [client.get(f"/api/replies/{n}").json() for n in range(1, 6)]
    long = [p for p in pieces if p["too_long"]]
    assert long
    assert all(p["found"] is None for p in long)


# ---- marks


def test_a_mark_and_back_without_aws(served: Served, scanned: TestClient) -> None:
    before = scanned.get(f"{HOME}/result", params=HERE).json()
    opened = served.aws.opened
    body = {"subject": BUCKET, "kind": "website", "note": "our downloads"}
    assert scanned.put(f"{HOME}/marks", json=body).json() == {"result_changed": True}
    assert (
        len(scanned.get(f"{HOME}/result", params=HERE).json()["paths"]) == 1
    )  # nor the way through the server
    assert scanned.get("/api/scans").json()[0]["paths"] == 1
    gone = scanned.request("DELETE", f"{HOME}/marks", params={"subject": BUCKET, "kind": "website"})
    assert gone.json() == {"result_changed": True}
    assert scanned.get(f"{HOME}/result", params=HERE).json() == before
    assert served.aws.opened == opened


def test_marks_that_do_not_work(scanned: TestClient) -> None:
    def put(**body: str) -> int:
        return scanned.put(f"{HOME}/marks", json=body).status_code

    assert put(subject="arn:aws:s3:::x", kind="website") == 404
    assert put(subject=BUCKET, kind="accepted") == 400
    assert put(subject=BUCKET, kind="nonsense") in (400, 422)
    assert put(subject=BUCKET, kind="website", value="{}") in (200, 400, 422)
    assert put(subject=BUCKET, kind="website", note="x" * 2_001) in (400, 422)
    gone = scanned.request("DELETE", f"{HOME}/marks", params={"subject": SERVER, "kind": "important"})
    assert gone.status_code == 404


# ---- files


@pytest.mark.row(166)
def test_the_json_file_reads_back_as_a_result(scanned: TestClient) -> None:
    reply = scanned.get(f"{HOME}/export", params=HERE)
    assert reply.headers["content-type"].startswith("application/json")
    name = re.search('filename="(.+)"', reply.headers["content-disposition"])
    assert name
    assert re.fullmatch(r"cloudsentinel-111122223333-us-east-1-\d{8}\.json", name[1])
    assert reply.json()["warning"].startswith("This file shows ways into account 111122223333")
    whole = Result.model_validate_json(reply.content)
    assert len(whole.paths) == 3
    page = scanned.get(f"{HOME}/result", params=HERE).json()
    assert [p.path_key for p in whole.paths] == [p["path_key"] for p in page["paths"]]


NASTY = [
    "[free money](https://evil.example)",
    "![x](https://evil.example/pixel.png)",
    "<img src=x onerror=alert(1)>",
    "<script>alert(1)</script>",
    "`code` **bold** _x_ ~~gone~~ | a | b |",
    "name\n# A heading\n- a list",
    "https://evil.example www.evil.example",
    "@somebody #1 mail@evil.example",
    "javascript:alert(1)",
    "\u202egnp.exe",
    "1. one",
    "&lt;b&gt;",
]


@pytest.mark.row(166)
def test_nasty_names_stay_harmless_in_markdown(served: Served, client: TestClient) -> None:
    def rename(a: Copy) -> None:
        a.server["Tags"] = [{"Key": "Name", "Value": " ".join(NASTY)}]

    after(served, client, lab(rename))
    reply = client.get(f"{HOME}/export", params=HERE | {"format": "md"})
    assert reply.headers["content-type"] == "text/markdown; charset=utf-8"
    text = reply.text
    assert "evil.example" in text  # it is there, only harmless
    assert not re.search(r"(?<!\\)[<`]|(?<!\\)\]\(|https?://|www\.|javascript:alert\(|\u202e", text)
    headings = {line for line in text.split("\n") if line.startswith("#")}
    assert not any("A heading" in h and not h.startswith("### ") for h in headings)


@pytest.mark.parametrize("name", NASTY)
def test_one_nasty_name(name: str) -> None:
    said = plain(name)
    assert "\n" not in said
    assert not re.search(r"(?<!\\)[<`*_\[\]|#]", said)
    assert not re.search(r"://|www\.|@\w", said)
    assert not re.match(r"[-+>#]|\d+[.)]", said)


def test_markdown_tells_the_same_story(scanned: TestClient) -> None:
    text = scanned.get(f"{HOME}/export", params=HERE | {"format": "md"}).text
    assert text.count("\n### ") == 3
    for part in ("## Paths", "## Servers", "## Worth fixing", "## What we couldn't read", "us-west-2"):
        assert part in text
    assert "None" not in text


@pytest.mark.row(43)
def test_a_login_in_an_error_text_is_gone_everywhere(served: Served, client: TestClient) -> None:
    """Made up, but it looks like the real thing."""
    login = "AKIA" + "IOSFODNN7EXAMPLE"
    account = lab()
    ask = account.ask("s3", "GetBucketPolicy", Bucket=CUSTOMERS)
    text = f"User with key {login} may not do this. aws_secret_access_key=" + "wJalrXUtnFEMI" + "K7MDENG" * 4
    account.replies[ask] = Reply(ask, Status.DENIED, None, account.replies[ask].read_at, "AccessDenied", text)
    after(served, client, account)
    shown = [client.get(f"{HOME}/export", params=HERE | {"format": f}).text for f in ("json", "md")]
    shown += [client.get(f"{HOME}/result", params=HERE).text, client.get(f"{HOME}/coverage").text]
    shown += [client.get(f"/api/replies/{n}").text for n in range(1, 60)] + [served.log_text()]
    assert any(CUSTOMERS in one for one in shown)
    for one in shown:
        assert login not in one
        assert "wJalrXUtnFEMI" not in one


def test_the_file_of_an_account_without_paths() -> None:
    text = as_markdown(finish(lab(both(open_ports(), block_public(BACKUPS)))))
    assert "None found. That is not a promise" in text
