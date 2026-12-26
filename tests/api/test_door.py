"""Who may talk to the app, and what it gives away when something is wrong."""

import inspect
import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from planted import password
from scans import Ticking
from served import START, Served

import cloudsentinel
from cloudsentinel.api.app import STATUS, build_routes
from cloudsentinel.api.shell import HEADERS, MOST_BYTES
from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import Store

CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def every_route(served: Served) -> list[tuple[str, str]]:
    """(method, address) of all routes under /api, read from the app itself."""
    described = build_routes(served.context).openapi()["paths"]
    found = [
        (m.upper(), re.sub(r"\{\w+\}", "x", path)) for path, methods in described.items() for m in methods
    ]
    assert len(found) >= 8
    return [*found, ("GET", "/api/nothing"), ("POST", "/api/nothing/here"), ("DELETE", "/api/scans")]


# ---- the link


@pytest.mark.row(160)
def test_the_link_works_once(served: Served) -> None:
    code = served.code()
    first = served.new_client()
    assert first.get("/api/profiles").status_code == 401
    assert first.post("/api/session", json={"code": code}).status_code == 204
    assert first.get("/api/profiles").status_code == 200

    second = served.new_client()
    again = second.post("/api/session", json={"code": code})
    assert (again.status_code, again.json()["code"]) == (401, "used_link")
    assert "already used" in again.json()["what"]
    assert "Press Enter in the terminal" in again.json()["do"]
    assert second.get("/api/profiles").json()["code"] == "locked"
    assert first.get("/api/profiles").status_code == 200  # a failed try doesn't end the good session


def test_a_wrong_code(served: Served) -> None:
    code = served.code()
    client = served.new_client()
    for wrong in ("", "x", code[:-1], code + "x", "ü"):
        assert client.post("/api/session", json={"code": wrong}).status_code == 401
    assert client.post("/api/session", json={"code": code}).status_code == 204  # guessing doesn't use it up


def test_before_any_link_was_made_no_code_fits(served: Served) -> None:
    assert served.new_client().post("/api/session", json={"code": ""}).status_code == 401


def test_a_link_lasts_ten_minutes(served: Served) -> None:
    early, late = served.code(), None
    served.time.seconds += 9 * 60
    assert served.new_client().post("/api/session", json={"code": early}).status_code == 204
    late = served.code()
    served.time.seconds += 10 * 60
    assert served.new_client().post("/api/session", json={"code": late}).status_code == 401


def test_a_new_link_ends_the_old_link_and_then_the_old_session(served: Served) -> None:
    old = served.connected()
    unused, newest = served.code(), served.code()
    assert served.new_client().post("/api/session", json={"code": unused}).status_code == 401
    assert old.get("/api/profiles").status_code == 200  # making a link isn't using it
    assert served.new_client().post("/api/session", json={"code": newest}).status_code == 204
    assert old.get("/api/profiles").status_code == 401


def test_the_cookie(served: Served) -> None:
    reply = served.new_client().post("/api/session", json={"code": served.code()})
    name, *flags = reply.headers["set-cookie"].split("; ")
    assert name.startswith("cs_session_8750=")
    assert {f.lower() for f in flags} == {"httponly", "samesite=strict", "path=/api"}
    assert reply.content == b""


def test_a_made_up_cookie(served: Served) -> None:
    served.connected()
    other = served.new_client()
    for value in ("x", "", "\u00fc".encode("latin-1").decode("latin-1")):
        reply = other.get("/api/profiles", headers={b"cookie": f"cs_session_8750={value}".encode("latin-1")})
        assert reply.status_code == 401


# ---- the address


@pytest.mark.row(161)
def test_no_route_without_the_door(served: Served) -> None:
    stranger, friend = served.new_client(), served.connected()
    for method, path in every_route(served):
        if path != "/api/session":
            assert stranger.request(method, path).status_code == 401, (method, path)
        wrong = friend.request(method, path, headers={"host": "evil.example:8750"}, json={"code": "x"})
        assert (wrong.status_code, wrong.json()["code"]) == (403, "wrong_address"), (method, path)
        if method in CHANGING:
            for origin in (
                "null",
                "https://evil.example",
                "http://127.0.0.1:8751",
                "https://127.0.0.1:8750",
                "",
            ):
                other = friend.request(method, path, headers={"origin": origin}, json={"code": "x"})
                assert other.status_code == 403, (method, path, origin)
            del friend.headers["origin"]
            assert friend.request(method, path, json={"code": "x"}).status_code == 403, (method, path)
            friend.headers["origin"] = served.door.address


@pytest.mark.row(157)
def test_another_website_in_the_same_browser(client: TestClient) -> None:
    theirs = {"origin": "https://evil.example", "sec-fetch-site": "cross-site"}
    asked_first = {**theirs, "access-control-request-method": "POST"}
    replies = [
        client.post("/api/scans", json=START, headers=theirs),
        client.get("/api/profiles", headers=theirs),
        client.options("/api/scans", headers=asked_first),
        client.get(
            "/api/profiles", headers={"sec-fetch-site": "cross-site"}
        ),  # browsers may leave the origin out
        client.get(
            "/api/profiles", headers={"sec-fetch-site": "same-site"}
        ),  # another program on this computer
    ]
    assert [r.status_code for r in replies] == [403] * 5
    assert not [h for r in replies for h in r.headers if h.startswith("access-control")]
    assert client.get("/api/scans").json() == []


def test_our_own_page(client: TestClient) -> None:
    ours = {"sec-fetch-site": "same-origin"}
    assert client.get("/api/profiles", headers=ours).status_code == 200
    del client.headers["origin"]  # browsers send none when a page reads from its own server
    assert client.get("/api/profiles", headers=ours).status_code == 200


@pytest.mark.row(158)
@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:8750", "127.0.0.1", "127.0.0.1:8751", "127.0.0.1.evil.example:8750"],
)
def test_a_foreign_name_for_this_computer(client: TestClient, host: str) -> None:
    for path in ("/api/profiles", "/", "/servers/i-0a1b"):
        reply = client.get(path, headers={"host": host})
        assert (reply.status_code, reply.json()["code"]) == (403, "wrong_address")


def test_vite_only_counts_with_dev(served: Served, store: Store, now: datetime, pages: Path) -> None:
    vite = {"host": "127.0.0.1:5173", "origin": "http://127.0.0.1:5173"}
    assert served.connected().get("/api/profiles", headers=vite).status_code == 403
    dev = Served(store, Ticking(now), pages, dev_port=5173)
    assert dev.connected().get("/api/profiles", headers=vite).status_code == 200
    assert dev.door.new_link().startswith("http://127.0.0.1:5173/#code=")
    dev.close()


# ---- the page


@pytest.mark.row(167)
@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/servers/i-0a1b",
        "/..%2f..%2fetc%2fpasswd",
        "/%2e%2e/%2e%2e/cloudsentinel.sqlite",
        "/a%00b",
        "/<script>",
        "//evil.example",
    ],
)
def test_odd_addresses_only_give_the_page(served: Served, path: str) -> None:
    reply = served.new_client().get(f"http://127.0.0.1:8750{path}")
    assert (reply.status_code, reply.text) == (200, "<!doctype html><title>CloudSentinel</title>")


@pytest.mark.row(167)
def test_no_file_outside_of_the_built_page(served: Served, pages: Path, client: TestClient) -> None:
    (pages.parent / "private.txt").write_text("private")
    for path in (
        "/assets/..%2f..%2fprivate.txt",
        "/assets/%2e%2e/%2e%2e/private.txt",
        "/assets/../../private.txt",
    ):
        assert "private" not in client.get(path).text
    for scan in ("..%2f..%2fprivate.txt", "%2e%2e", "x' OR '1'='1", "%00"):
        assert client.get(f"/api/scans/{scan}").status_code == 404


def test_localhost_leads_to_the_name_that_the_cookie_belongs_to(served: Served) -> None:
    reply = served.new_client().get("/servers/x", headers={"host": "localhost:8750"})
    assert (reply.status_code, reply.headers["location"]) == (307, "http://127.0.0.1:8750/servers/x")


@pytest.mark.row(187)
def test_without_built_pages(store: Store, now: datetime, tmp_path: Path) -> None:
    bare = Served(store, Ticking(now), tmp_path / "missing")
    reply = bare.new_client().get("/")
    assert (reply.status_code, "npm run build" in reply.text) == (503, True)
    bare.close()


# ---- every reply


def test_the_headers_are_on_every_reply(
    served: Served, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> None:
        raise RuntimeError

    replies = {
        204: served.new_client().post("/api/session", json={"code": served.code()}),
        401: client.get("/api/profiles"),
        403: client.get("/api/profiles", headers={"host": "x"}),
        200: client.get("/"),
        404: client.get("/assets/missing.js"),
        413: client.post("/api/check", content=b"x" * (MOST_BYTES + 1)),
    }
    client = served.connected()
    replies[400] = client.post("/api/check", json={})
    monkeypatch.setattr(served.aws, "profiles", broken)
    replies[500] = client.get("/api/profiles")
    for status, reply in replies.items():
        assert reply.status_code == status
        for name, value in HEADERS.items():
            assert reply.headers[name] == value, (status, name)
        assert reply.headers["cache-control"] == "no-store"
        assert "server" not in reply.headers
    file = client.get("/assets/app-1a2b.js")
    assert file.headers["content-security-policy"] == HEADERS["Content-Security-Policy"]
    assert "immutable" in file.headers["cache-control"]  # its name changes with its content


def test_nothing_may_run_that_is_not_ours() -> None:
    policy = HEADERS["Content-Security-Policy"]
    assert "default-src 'none'; script-src 'self';" in policy
    assert "http" not in policy


def test_too_much(client: TestClient, served: Served) -> None:
    def endless() -> Any:
        yield b"{}"

    big = client.post("/api/check", content=b" " * (MOST_BYTES + 1))
    unknown = client.post("/api/check", content=endless())  # sent in pieces, without a length
    odd = client.post("/api/check", content=b"{}", headers={"content-length": "-1"})
    assert [r.status_code for r in (big, unknown, odd)] == [413] * 3
    just_fits = {**START, "service": "x" * (MOST_BYTES - 200)}
    assert client.post("/api/scans", json=just_fits).status_code == 400


# ---- errors


@pytest.mark.row(168)
def test_a_mistake_of_ours_gives_a_number_and_no_details(
    served: Served,
    client: TestClient,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    login = password(1)
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    served.log.catch_others()
    try:
        raise ValueError(f"policy with {login}")
    except ValueError as cause:
        served.aws.trouble = RuntimeError(f"it fell over {login}")
        served.aws.trouble.__cause__ = cause
    reply = client.post("/api/check", json={"profile": "lab", "region": "us-east-1"})
    ref = reply.json()["ref"]
    assert (reply.status_code, reply.json()["code"]) == (500, "bug")
    assert re.fullmatch("[0-9a-f]{8}", ref)
    assert ref in reply.json()["what"]

    log = served.log_text()
    assert log.count(f"bug {ref} RuntimeError at ") == 1  # noted once, although two places catch it
    assert "session.py:" in log
    assert "after ValueError at test_door.py:" in log
    said = capfd.readouterr()
    for text in (reply.text, log, said.out, said.err):
        assert login not in text
        assert "fell over" not in text


def test_errors_of_libraries_go_to_the_log_without_their_text(
    served: Served, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    served.log.catch_others()
    try:
        raise ValueError(password(1))
    except ValueError:
        logging.getLogger("uvicorn.error").exception("Exception in ASGI application %s", password(1))
    said = capfd.readouterr()
    assert (said.out, said.err) == ("", "")
    log = served.log_text()
    assert "error from uvicorn.error" in log
    assert "ValueError at test_door.py:" in log
    assert password(1) not in log


def test_a_full_disk_does_not_print_the_error_that_we_hide(
    served: Served, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(_: object) -> bool:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(served.log._file, "shouldRollover", full)
    try:
        raise ValueError(password(1))
    except ValueError as error:
        assert re.fullmatch("[0-9a-f]{8}", served.log.bug(error))
    assert capfd.readouterr().err == ""


def test_the_log_names_the_route_and_not_the_address(served: Served, client: TestClient) -> None:
    code = served.code()
    client.post("/api/session", json={"code": code})
    client.get("/api/scans/scan-1234", params={"account": "aws:111122223333"})
    client.get("/servers/i-0a1b")
    log = served.log_text()
    assert re.search(r"GET /api/scans/\{scan\} 404 \d+ms", log)
    assert re.search(r"POST /api/session 204 \d+ms", log)
    assert re.search(r"GET /\{rest:path\} 200 \d+ms", log)
    for private in ("scan-1234", "111122223333", "i-0a1b", code, client.cookies["cs_session_8750"]):
        assert private not in log


def test_input_errors_name_the_field_and_not_the_value(client: TestClient) -> None:
    for sent, field in [
        ({**START, "region": "private-value"}, "region"),
        ({**START, "region": "us-east-1\n"}, "region"),
        ({**START, "service": "private-value"}, "service"),
        ({**START, "profile": ["private-value"]}, "profile"),
        ({"service": "ec2", "region": "us-east-1"}, "profile"),
    ]:
        reply = client.post("/api/scans", json=sent)
        assert (reply.status_code, reply.json()["code"]) == (400, "bad_input")
        assert reply.json()["what"] == f"Missing or wrong: {field}."
        assert "private-value" not in reply.text
    assert (
        client.post(
            "/api/scans", content=b"{private", headers={"content-type": "application/json"}
        ).status_code
        == 400
    )


def test_every_problem_says_what_to_do(served: Served, client: TestClient) -> None:
    for code in ("signed_out", "root_user", "offline", "disk_full"):
        served.aws.trouble = UserProblem(code, "It ended.", "Sign in again.", "aws login --profile lab")
        reply = client.post("/api/scans", json=START)
        assert reply.status_code == STATUS.get(code, 409)
        assert reply.json() == {
            "code": code,
            "what": "It ended.",
            "do": "Sign in again.",
            "command": "aws login --profile lab",
            "scan": None,
            "ref": None,
        }


def test_all_problems_in_the_code_have_both_texts() -> None:
    """Looks at the source: every `UserProblem(...)` has a code, what happened and what to do."""
    source = Path(inspect.getfile(cloudsentinel)).parent
    made = [
        m
        for f in source.rglob("*.py")
        for m in re.findall(r"UserProblem\(\s*([^\s,)]+),\s*([^\s)])", f.read_text())
    ]
    assert len(made) > 25
    assert [m for m in made if not m[0].startswith('"')] == []


def test_no_route_takes_a_key(served: Served) -> None:
    app = build_routes(served.context)
    app.include_router(APIRouter())
    names = re.findall(r'"(?:name|title)": "([^"]+)"', json.dumps(app.openapi()))
    fields = [f for s in app.openapi()["components"]["schemas"].values() for f in s.get("properties", {})]
    assert {"profile", "region", "code"} <= set(fields)
    found = {n.lower().replace(" ", "_") for n in names + fields}
    # In a result a "key" is the name of a path or a finding, a fingerprint of it
    names_of_paths = {"path_key", "variant_key", "pair_key", "key"}
    assert {n for n in found if re.search("key|secret|password|token", n)} == names_of_paths
    taken = json.dumps([s for n, s in app.openapi()["components"]["schemas"].items() if n.endswith("In")])
    assert "subject" in taken
    assert not re.search("key|secret|password|token", taken, re.IGNORECASE)


def test_no_open_description_of_the_api(client: TestClient) -> None:
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert client.get(path).text.startswith("<!doctype html><title>CloudSentinel")
    assert client.get("/api/openapi.json").status_code == 404
