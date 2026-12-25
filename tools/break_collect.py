"""Breaks the rules for signing in and reading AWS, one at a time: `uv run python tools/break_collect.py`."""

import sys

from breaking import Break, run

C, S, P, W = "collect/catalogue.py", "aws/session.py", "aws/problems.py", "aws/caller.py"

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
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/collect"))
