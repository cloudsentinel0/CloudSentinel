"""Finds logins in free text: keys, passwords, tokens. Says what kind and where, never the login itself."""

import base64
import binascii
import email
import hashlib
import hmac
import re
import zlib
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from itertools import islice
from typing import Any, Literal

Kind = Literal["aws_key", "aws_secret", "url_with_password", "password", "token", "private_key", "pointer"]

MOST_TEXT = 1_000_000  # characters. A start script has at most 16 KB, but a zipped one can be a bomb
MOST_FOUND = 200  # per text. More than that is not a start script

WORDS = (
    r"(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|client[_-]?key|credentials?|auth[_-]?key)"
)
KEY_ID = re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])")
AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
PRIVATE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----"
    r".*?(?:-----END (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
URL = re.compile(
    r"\b([a-z][a-z0-9+.-]{1,20})://([^\s:/@'\"]{0,120}):([^\s/@'\"][^\s@'\"]{0,300})@([^\s/'\"?#,]{1,250})(/[^\s'\"?#,]*)?",
    re.I,
)
TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{18,}"
    r"|xox[abeprs]-[A-Za-z0-9-]{10,}|[sr]k_live_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{35}|npm_[A-Za-z0-9]{30,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{30,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
NAMED = re.compile(
    r"(?<![\w.])([\w.-]{0,60}" + WORDS + r"[\w.-]{0,30})\\?[\"']?[ \t]*(?::=|=>|=|:)[ \t]*"
    r"(\\?\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s'\"`;&|<>,]{3,400})",
    re.I,
)
FLAG = re.compile(
    r"(?:\b(?:mysql\w{0,20}|mariadb[\w-]{0,20}|sshpass|mongo\w{0,20})\b[^\n]{0,200}?[ \t]-p"
    r"|(?<!\S)-u[ \t]+[^\s:]{1,120}:|(?<!\S)--?[\w-]{0,60}" + WORDS + r"[ \t]+"
    r"|^[ \t]*(?:password|requirepass|masterauth)[ \t]+)[\"']?([^\s'\"$<-][^\s'\"]{3,200})",
    re.I | re.M,
)
POINTER = re.compile(
    r"(arn:aws[\w-]*:(?:secretsmanager|ssm):[^\s'\"},);]{1,400}|\{\{resolve:(?:secretsmanager|ssm-secure|ssm):[^}]{1,400}\}\})"
)
# "token_ttl = 300" is about a login, and isn't one
ABOUT = re.compile(
    r"(?i)(?:(?:[_.-]|(?<=[a-z]))(?:arn|ur[il]|name|id|path|file|dir|endpoint|host|region|ttl|seconds|minutes"
    r"|hours|days|expir\w*|timeout|type|length|rotat\w*|enabled?|policy|version|algorithm|owner))$"
)
NOT_A_LOGIN = re.compile(
    r"(?i)(?:|\$.*|%.*%|<.*>|\{\{.*\}\}|\*+|x{3,}|\.{3,}|your[-_ ].*|change[-_ ]?me|replace[-_ ]?me|null|none|true"
    r"|false|nil|undefined|required|optional|and|or|is|the|for|file|from|here|manager|value|string|arn:.*)"
)
JUST_BEFORE = re.compile(r"([\w.-]{1,60})\\?[\"']?[ \t]*[:=][ \t]*\\?[\"']?\Z")


@dataclass(frozen=True, slots=True)
class Login:
    kind: Kind
    start: int
    end: int
    name: str = ""
    hint: str = ""


def find(text: str, name: str = "") -> list[Login]:
    """`name` is what the text belongs to, for example the name of a variable. A pointer is a link, not a login."""
    text = text[:MOST_TEXT]
    found: list[Login] = []
    for login in islice(_all(text, name), 5 * MOST_FOUND):
        if len(found) < MOST_FOUND and all(login.end <= f.start or f.end <= login.start for f in found):
            found.append(login)
    if not found and _names_a_login(name) and not NOT_A_LOGIN.fullmatch(text.strip()):
        found.append(Login("password", 0, len(text), name))
    return sorted(found, key=lambda f: f.start)


def _all(text: str, name: str) -> Iterator[Login]:
    """The sure kinds first: where two overlap, the first one counts."""

    def named(start: int) -> str:
        before = JUST_BEFORE.search(text, max(0, start - 80), start)
        return before[1] if before else name

    for m in PRIVATE.finditer(text):
        yield Login("private_key", *m.span(), named(m.start()))
    has_key = False
    for m in KEY_ID.finditer(text):
        has_key = True
        yield Login("aws_key", *m.span(1), named(m.start()), f"{m[1][:4]}…{m[1][-4:]}")
    for m in URL.finditer(text):
        if not NOT_A_LOGIN.fullmatch(m[3]):
            yield Login("url_with_password", *m.span(3), named(m.start()), _address(m))
    for m in TOKEN.finditer(text):
        yield Login("token", *m.span(1), named(m.start()))
    for m in POINTER.finditer(text):
        yield Login("pointer", *m.span(1), named(m.start()), m[1][:200])
    for m in AWS_SECRET.finditer(text):
        near = has_key or "secret" in text[max(0, m.start() - 80) : m.start()].lower()
        if near and all(re.search(some, m[1]) for some in ("[a-z]", "[A-Z]", "[0-9/+]")):
            yield Login("aws_secret", *m.span(1), named(m.start()))
    for m in NAMED.finditer(text):
        value = m[2].strip("\\\"'")
        if m[1].lower() in ("pwd", "oldpwd") and value.startswith(("/", "~")):
            continue  # the folder that a shell is in
        if _names_a_login(m[1]) and not NOT_A_LOGIN.fullmatch(value) and not value.startswith("$"):
            start = m.start(2) + m[2].index(value)
            yield Login("password", start, start + len(value), m[1].strip("-."))
    for m in FLAG.finditer(text):
        if not NOT_A_LOGIN.fullmatch(m[1]):
            yield Login("password", *m.span(1), "command line")


def _names_a_login(name: str) -> bool:
    return bool(re.search(WORDS, name, re.I)) and not ABOUT.search(name)


def _address(url: re.Match[str]) -> str:
    """The address without its password. A user name can be a token itself, and so can a part of a web path."""
    kind, user, host, path = url[1], url[2], url[4], url[5] or ""
    user = user if len(user) <= 32 and not KEY_ID.search(user) else "…"
    path = "" if kind.lower().startswith("http") or len(path) > 60 else path
    return without_sure_logins(f"{kind}://{user}@{host}{path}")


def without_sure_logins(text: str) -> str:
    """Cuts only what can't be anything but a login, so it may be used on every name and setting."""
    text = PRIVATE.sub("[private key taken out]", text)
    text = TOKEN.sub("[token taken out]", text)
    return URL.sub(lambda m: f"{m[1]}://{m[2]}:[taken out]@{m[4]}{m[5] or ''}", text)


def without_logins(text: str) -> str:
    """Cuts everything that looks like a login. For sentences, such as an error text."""
    for login in reversed(find(text)):
        if login.kind != "pointer":
            text = f"{text[: login.start]}[taken out]{text[login.end :]}"
    return text


def fingerprint(key: bytes, text: str) -> str:
    """The same login has the same one everywhere. Without the key nobody can try out passwords against it."""
    return hmac.new(key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


def summary(text: str, key: bytes, name: str = "") -> dict[str, Any]:
    """What we save in place of a free text."""
    found = find(text, name)
    out: dict[str, Any] = {
        "taken_out": True,
        "characters": len(text),
        "fingerprint": fingerprint(key, text),
        "found": [
            {
                "kind": f.kind,
                "line": text.count("\n", 0, f.start) + 1,
                "fingerprint": fingerprint(key, text[f.start : f.end]),
                **({"name": f.name} if f.name else {}),
                **({"hint": f.hint} if f.hint else {}),
            }
            for f in found
        ],
    }
    return out | ({"more": True} if len(found) == MOST_FOUND else {})


# ---- start scripts


def opened(script: str) -> str:
    """Start scripts come as base64. Inside they can be zipped, a mail with several parts, or from Windows."""
    try:
        raw = base64.b64decode("".join(script.split()), validate=True)
    except (binascii.Error, ValueError):
        return script[:MOST_TEXT]
    text = _as_text(raw)
    if not re.match(r"(?i)\s*(content-type|mime-version):", text):
        return text
    parts: list[str] = []
    for part in email.message_from_string(text).walk():
        payload = part.get_payload(decode=True)
        if not part.is_multipart() and isinstance(payload, bytes) and sum(map(len, parts)) < MOST_TEXT:
            parts.append(_as_text(payload))
    return "\n".join(parts)[:MOST_TEXT]


def _as_text(raw: bytes) -> str:
    if raw[:2] == b"\x1f\x8b":
        with suppress(
            zlib.error
        ):  # broken: then only its length and fingerprint are saved, as for every other
            raw = zlib.decompressobj(31).decompress(raw, MOST_TEXT)
    raw = raw[:MOST_TEXT]
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw[1:200:2].count(0) > len(raw[1:200:2]) // 2:  # Windows, without saying so
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-8", "replace")
