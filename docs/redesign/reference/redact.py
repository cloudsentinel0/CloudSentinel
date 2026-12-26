"""Takes logins out of AWS replies before anything is saved, logged or shown.

Some settings hold free text: start scripts, function variables, stack parameters. That text is never saved, not even the harmless part,
because a login we don't recognise would then be saved too. What stays: which kinds of login were found, their names, the line, and a
fingerprint (keyed, so nobody can guess the login from it). Everything else in a reply is only checked for things that are always secret."""
import base64, binascii, email, hashlib, hmac, io, re, zlib

VERSION = 1
MAX_TEXT = 1_000_000                       # a start script is at most 16 KB, but a zipped one can be a bomb

WORDS = r"(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?key|credentials?|auth[_-]?key)"
KEY_ID = re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])")
AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
URL = re.compile(r"\b([a-z][a-z0-9+.-]{1,20})://([^\s:/@'\"]{0,120}):([^\s/@'\"][^\s@'\"]{0,300})@([^\s/'\"?#,]+)(/[^\s'\"?#,]*)?", re.I)
TOKEN = re.compile(r"(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{18,}|xox[abeprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}"
                   r"|AIza[A-Za-z0-9_-]{35}|npm_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
NAMED = re.compile(r"(?i)(?<![\w.])([\w.-]{0,60}" + WORDS + r"[\w.-]{0,30})[\"']?[ \t]*(?::=|=>|=|:)[ \t]*(\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s'\"`;&|<>,]{3,400})")
FLAG = re.compile(r"(?m)(?:\b(?:mysql\w*|mariadb[\w-]*|sshpass|mongo\w*)\b[^\n]*?[ \t]-p|(?<!\S)-u[ \t]+[^\s:]+:|(?<!\S)--?[\w-]*" + WORDS + r"[ \t]+|^[ \t]*(?:password|requirepass|masterauth)[ \t]+)[\"']?([^\s'\"$<-][^\s'\"]{3,200})", re.I)
POINTER = re.compile(r"(arn:aws[\w-]*:(?:secretsmanager|ssm):[^\s'\"},);]+|\{\{resolve:(?:secretsmanager|ssm-secure|ssm):[^}]+\}\})")
NOT_A_LOGIN = re.compile(r"(?i)^(?:|\$.*|%.*%|<.*>|\{\{.*\}\}|\*+|x{3,}|\.{3,}|your[-_ ].*|change[-_ ]?me|replace[-_ ]?me|null|none|true|false|nil|undefined|required|optional|and|or|is|the|for|file|from|here|manager|value|string)$")

# (service:operation) -> paths to free text. [] = every item of a list, {} = every value of a map
FREE_TEXT = {
    "ec2:DescribeInstanceAttribute": ["UserData.Value"],
    "ec2:DescribeLaunchTemplateVersions": ["LaunchTemplateVersions[].LaunchTemplateData.UserData"],
    "autoscaling:DescribeLaunchConfigurations": ["LaunchConfigurations[].UserData"],
    "lambda:ListFunctions": ["Functions[].Environment.Variables{}"],
    "cloudformation:DescribeStacks": ["Stacks[].Parameters[].ParameterValue", "Stacks[].Outputs[].OutputValue"],
}


def fingerprint(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:32]


def as_text(value: str) -> str:
    """Start scripts come as base64, sometimes zipped, sometimes as a mail with several parts."""
    try: raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError): return value[:MAX_TEXT]
    if raw[:2] == b"\x1f\x8b":
        try: raw = zlib.decompressobj(31).decompress(raw, MAX_TEXT)
        except zlib.error: pass
    text = raw[:MAX_TEXT].decode("utf-8", "replace")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"): text = raw[:MAX_TEXT].decode("utf-16", "replace")
    if re.match(r"(?i)(content-type|mime-version):", text):
        parts = []
        for p in email.message_from_string(text).walk():
            if p.is_multipart(): continue
            b = p.get_payload(decode=True) or b""
            if b[:2] == b"\x1f\x8b": b = zlib.decompressobj(31).decompress(b, MAX_TEXT)
            parts.append(b.decode("utf-8", "replace"))
        text = "\n".join(parts)
    return text


def look(text: str, key: bytes, name: str = "") -> list[dict]:
    """Every login in a piece of free text. Never returns the login itself."""
    finds, taken = [], []

    def add(kind, value, start, **more):
        if any(a < start + len(value) and start < b for a, b in taken): return
        taken.append((start, start + len(value)))
        finds.append({"kind": kind, "line": text.count("\n", 0, start) + 1, "fingerprint": fingerprint(key, value), **({"name": more.pop("name", "") or name} if more.get("name") or name else {}), **more})

    for m in PRIVATE.finditer(text): add("private_key", m[0], m.start())
    for m in KEY_ID.finditer(text): add("aws_key", m[1], m.start(1), hint=f"{m[1][:4]}…{m[1][-4:]}")
    for m in URL.finditer(text):
        if not NOT_A_LOGIN.match(m[3]): add("url_with_password", m[3], m.start(3), hint=f"{m[1]}://{m[2]}@{m[4]}{(m[5] or '')[:60]}")
    for m in TOKEN.finditer(text): add("token", m[1], m.start(1))
    for m in POINTER.finditer(text): add("pointer", m[1], m.start(1), hint=m[1][:200])        # says where the login is kept. Not a login, but a useful link
    has_aws = any(f["kind"] == "aws_key" for f in finds)
    for m in AWS_SECRET.finditer(text):
        near = text[max(0, m.start() - 80):m.start()].lower()
        if (has_aws or "secret" in near) and re.search(r"[a-z]", m[1]) and re.search(r"[A-Z]", m[1]) and re.search(r"[0-9/+]", m[1]): add("aws_secret", m[1], m.start(1))
    for m in NAMED.finditer(text):
        v = m[2].strip("\"'")
        if not NOT_A_LOGIN.match(v) and not v.startswith(("$", "arn:")): add("password", v, m.start(2) + (m[2][0] in "\"'"), name=m[1].strip("-."))
    for m in FLAG.finditer(text):
        if not NOT_A_LOGIN.match(m[1]): add("password", m[1], m.start(1), name="command line")
    if name and re.search(WORDS, name, re.I) and not finds and not NOT_A_LOGIN.match(text.strip()): add("password", text, 0)
    return sorted(finds, key=lambda f: (f["line"], f["kind"], f["fingerprint"]))


def always_secret(s: str) -> str:
    """For all other strings: only things that can't be anything but a login."""
    s = PRIVATE.sub("[private key taken out]", s)
    s = TOKEN.sub("[token taken out]", s)
    return URL.sub(lambda m: f"{m[1]}://{m[2]}:[taken out]@{m[4]}{m[5] or ''}", s)


def clean(call: str, content, key: bytes):
    """Returns (contents that are safe to save, everything that was found). The input is not changed."""
    finds = []

    def note(value, where, name=""):
        text = as_text(value) if not name else value
        got = look(text, key, name); finds.extend(dict(f, where=where) for f in got)
        return {"taken_out": True, "characters": len(text), "fingerprint": fingerprint(key, text), "found": got}

    def walk(x, paths, where):
        if isinstance(x, dict):
            out = {}
            secret_tag = set(x) >= {"Key", "Value"} and isinstance(x.get("Value"), str) and re.search(WORDS, str(x["Key"]), re.I) and not NOT_A_LOGIN.match(x["Value"]) and not POINTER.match(x["Value"])
            for k, v in x.items():
                sub = [p[1:] for p in paths if p[0] == k]
                if [] in sub and isinstance(v, str): out[k] = note(v, f"{where}.{k}".strip("."), str(x.get("ParameterKey") or x.get("OutputKey") or ""))
                elif ["{}"] in sub and isinstance(v, dict): out[k] = {n: note(str(val), f"{where}.{k}.{n}".strip("."), n) for n, val in v.items()}
                elif k == "Value" and secret_tag:
                    finds.append({"kind": "password", "line": 1, "name": x["Key"], "fingerprint": fingerprint(key, v), "where": f"{where}.tag"}); out[k] = "[taken out]"
                elif isinstance(v, str) and re.search(r"(?i)(description|comment|notes?)$", k) and any(f["kind"] != "pointer" for f in look(v, key)):
                    finds.extend(dict(f, where=f"{where}.{k}".strip(".")) for f in look(v, key)); out[k] = "[a login was taken out]"
                else: out[k] = walk(v, sub, f"{where}.{k}")
            return out
        if isinstance(x, list): return [walk(v, [p[1:] if p and p[0] == "[]" else p for p in paths], f"{where}[{i}]") for i, v in enumerate(x)]
        return always_secret(x) if isinstance(x, str) else x

    split = [[part for piece in p.split(".") for part in re.findall(r"\[\]|\{\}|[^\[\]{}]+", piece)] for p in FREE_TEXT.get(call, [])]
    return walk(content, split, ""), finds
