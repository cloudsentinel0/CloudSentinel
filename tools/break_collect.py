"""Breaks the rules for signing in and reading AWS, one at a time: `uv run python tools/break_collect.py`."""

import sys

from breaking import Break, run

C, S, P, W = "collect/catalogue.py", "aws/session.py", "aws/problems.py", "aws/caller.py"
E, G, L = "collect/errors.py", "collect/pages.py", "collect/lanes.py"
R, Y, T = "collect/reader.py", "collect/replay.py", "collect/together.py"

NEAR = {
    file: f"tests/collect/test_{name}.py"
    for file, name in {
        **{C: "catalogue", S: "session", P: "session", W: "caller"},
        **{E: "errors", G: "pages", L: "lanes", R: "reader", Y: "reader", T: "lanes"},
    }.items()
}

BREAKS = [
    # The list of calls
    Break("any call can be sent", S, 'client.meta.events.register("provide-client-params", self._guard(service))', "pass"),
    Break("only the service counts", S, 'if f"{service}:{model.name}" not in self._calls:', "if not service:"),
    Break("a typo in the file is ignored", C, "    if f:\n", "    if False:\n"),
    Break("the second of two equal calls wins", C, "if name in calls:", "if False:"),
    Break("a question may miss a parameter", C, "if set(params) != set(self.takes):", "if False:"),
    Break("an empty filter is sent", C, "if empty := [k for k, v in params.items() if not v]:", "if empty := []:"),
    Break("a bucket's policy belongs to one region", C, 'or (self.where == "item" and self.service == "s3")', ""),
    # Profiles
    Break("a login hides an old key", S, "if key & in_credentials:", "if False:"),
    Break("a role isn't seen as one", S, 'if "role_arn" in lines:', "if False:"),
    Break("names aren't quoted", S, 'at = f"--profile {shlex.quote(name)}"', 'at = f"--profile {name}"'),
    Break("signs in to the role, not to what is behind it", S, 'name = sections[name].get("source_profile", "")', "break"),
    Break("the role of this machine is used", S, "chain.remove(elsewhere)", "pass"),
    Break("asks for a code and waits for ever", S, "role._prompter = _no_questions", 'role._prompter = lambda _: "123456"'),
    Break("doesn't see what the CLI saved", S, "role.cache = _CliCache()", "role.cache = {}"),
    Break("a fake local AWS is believed", S, "core.set_default_client_config(Config(**REAL_AWS))", "pass"),
    Break("a new client each time", S, "self._clients[service, region] = client", "return client"),
    Break("a region that is off counts as on", S, '!= "not-opted-in"', '!= "off"'),
    Break("an ended sign-in looks like 'may not list'", S, "                raise problem from error\n            return None", "                pass\n            return None"),
    # What to tell the person
    Break("a wrong clock looks like a wrong key", P, 'or (code in WRONG_KEY | {"RequestExpired"} and off)', ""),
    Break("the text about the time isn't read", P, "if code in WRONG_KEY and re.search(", "if False and re.search("),
    Break("two minutes count as a wrong clock", P, "off >= AWS_ACCEPTS", "off >= AWS_ACCEPTS / 5"),
    Break("only a slow clock is noticed", P, "off = abs(now - parsedate_to_datetime(sent))", "off = now - parsedate_to_datetime(sent)"),
    Break("shows what another program said", P, "The program that signs in {who} failed.", "The program that signs in {who} failed: {error}"),
    Break("every refusal is about the role", P, "if error.operation_name in {", "if error.operation_name or error.operation_name in {"),
    Break("an old CLI is good enough", P, "if version < LOGIN_NEEDS:", "if False:"),
    Break("the root user may scan", W, 'if arn.resource == "root":', "if False:"),
    Break("everyone called root is the root user", W, 'arn.resource == "root"', 'arn.resource.endswith("root")'),
    # What an error means
    Break("'there is none' counts for every call", E, "if code in call.none:", 'if code in call.none or code == "NoSuchBucketPolicy":'),
    Break("'there is none' is an error", E, "if code in call.none:", "if False:"),
    Break("a region that is off looks like a bad key", E, "(code in WRONG_KEY and region_on is False)", "False"),
    Break("guesses that the key is bad", E, "if code in WRONG_KEY and region_on is None:", "if False:"),
    Break("an ended sign-in is just an error", E, "    if problem := signing_in(error):\n        raise problem from error\n    if code in THROTTLED", "    if code in THROTTLED"),
    Break("'too many calls' looks like a refusal", E, "if code in THROTTLED or number == 429:", "if False:"),
    Break("a refusal without a known code", E, "if code in DENIED or number == 403:", "if code in DENIED:"),
    Break("AWS's own trouble is our mistake", E, "if number >= 500", "if number >= 5000"),
    Break("no connection means no such service", E, "and not in_region:", "and True:"),
    Break("offers a permission that can't help", E, 'case "organization":', 'case "nobody":'),
    Break("keeps the long coded message", E, 'text = re.sub(r"\\s*Encoded authorization failure message:.*", "", text, flags=re.S)', "pass"),
    # Pages
    Break("stops at an empty page", G, "        empty = 0 if _count(page, call) else empty + 1\n", "        if not _count(page, call):\n            break\n        empty = 0\n"),
    Break("empty pages for ever", G, "or empty >= MOST_EMPTY", ""),
    Break("the same token for ever", G, "if token in seen or", "if"),
    Break("no limit on rows", G, "if (out.rows or 0) >= most:", "if False:"),
    Break("a cut list looks complete", G, 'return f"stopped at {most:,}", None', "return None, None"),
    Break("a failed page looks complete", G, 'return f"page {out.count + 1} failed", error', "return None, None"),
    Break("a surprise token is ignored", G, 'return "AWS says there is more, and we didn\'t expect that", None', "return None, None"),
    Break("a stopped list looks complete", G, 'return "stopped early", None', "return None, None"),
    Break("keeps the last page only", G, "home.setdefault(last, []).extend(_dig(page, path) or [])", "home[last] = _dig(page, path) or []"),
    Break("tokens are saved", G, '("ResponseMetadata", *TOKENS, *CUT)', '("ResponseMetadata",)'),
    Break("doesn't know one kind of token", G, '    "LastEvaluatedTableName",\n', ""),
    Break("the size of a page isn't sent", G, "if call.size else {}", "if False else {}"),
    # Speed
    Break("no waiting", L, "at = max(now, lane.next_at)", "at = now"),
    Break("all regions in one lane", L, "self._lane(name, region)\n        with lane.lock:\n            now = self._clock()\n            if", 'self._lane(name, "x")\n        with lane.lock:\n            now = self._clock()\n            if'),
    Break("a complaint changes nothing", L, "lane.share = max(SLOWEST, lane.share / 2)", "pass"),
    Break("slow for ever", L, "lane.share = min(1.0, lane.share * 2)", "pass"),
    Break("slower and slower", L, "max(SLOWEST, lane.share / 2)", "lane.share / 2"),
    Break("nobody hears why it waits", L, "self._waiting(name, seconds)", "pass"),
    Break("a place is never given back", L, "lane.places.release()", "pass"),
    # The reader
    Break("every bucket is asked at home", R, 'if call.where == "item" and call.service == "s3":', "if False:"),
    Break("forgets where the buckets are", R, 'if call.name == "s3:ListBuckets":', "if False:"),
    Break("the time after reading", R, "            plain(pages.content),\n            start,", "            plain(pages.content),\n            self._clock(),"),
    Break("doesn't hear 'too many calls'", R, "if code in THROTTLED:", "if False:"),
    Break("nine tries with an ended sign-in", R, "raise ClientError(parsed_response, operation)", "pass"),
    Break("fixed parameters are left out", R, "{**call.send, ", "{"),
    Break("half a reply counts as whole", R, "Status.PARTIAL if pages.why_cut else Status.OK", "Status.OK"),
    Break("a saved account says 'denied' by itself", Y, 'if self._unknown == "fail":', "if False:"),
    # Many at once
    Break("no second chance", T, "if reply.status in AGAIN:", "if False:"),
    Break("no pause before it", T, "if not stop.wait(PAUSE):", "if not stop.is_set():"),
    Break("forgets who had no second chance", T, "for reply in left.values():", "for reply in ():"),
    Break("an ended sign-in goes unnoticed", T, "    if trouble:\n        raise trouble", "    pass"),
    Break("what came late is lost", T, "        for reply in unlucky:\n            done(reply)\n        raise", "        raise"),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/collect", NEAR))
