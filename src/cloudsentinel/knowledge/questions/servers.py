"""Facts about one server."""

from cloudsentinel.account.servers import role_in, server, short
from cloudsentinel.answers import Answer, NotRead, no, yes
from cloudsentinel.engine.rules import Open, Options

from .base import Look, not_read, question


@question("server_role", "server", "role", say="{0} carries the role {1}")
class ServerRole:
    """I has an instance profile, and R is the role in it."""

    @staticmethod
    def find(look: Look, args: Open) -> Options:
        machines = Options(((args[0],),)) if args[0] else look.all("server")
        rows, gaps = [], list(machines.not_read)
        for (arn,) in machines.rows:
            try:
                profile = server(look.picture, look.account, arn).profile
                if profile and (found := role_in(look.picture, profile)):
                    rows.append((arn, found[0]))
            except NotRead as gap:
                gaps.append(not_read(gap))
        return Options(tuple(rows), tuple(gaps))

    @staticmethod
    def check(look: Look, arn: str, role: str) -> Answer:
        one = server(look.picture, look.account, arn)
        if one.profile is None:
            return no(one.proof(f"{one.id} has no instance profile"))
        found = role_in(look.picture, one.profile)
        if found is None:
            return no(one.proof(f"instance profile {short(one.profile)} is empty", "/IamInstanceProfile"))
        has = one.proof(f"{one.id} has instance profile {short(one.profile)}", "/IamInstanceProfile")
        return yes(has, found[1]) if found[0] == role else no(has, found[1])


@question("metadata_on", "server", say="{0} hands out the credentials of its role")
class MetadataOn:
    """The metadata service of I is on. Version 1 or 2 makes no difference to somebody who runs commands there."""

    @staticmethod
    def find(look: Look, args: Open) -> Options:
        return look.all("server")

    @staticmethod
    def check(look: Look, arn: str) -> Answer:
        one = server(look.picture, look.account, arn)
        options = one.record.get("MetadataOptions", {})
        if "HttpEndpoint" not in options:
            raise NotRead(one.ask, f"the metadata settings of {one.id}")
        if options["HttpEndpoint"] == "disabled":
            return no(one.proof("the metadata service is switched off", "/MetadataOptions/HttpEndpoint"))
        return yes(one.proof("the metadata service is on", "/MetadataOptions/HttpEndpoint"))
