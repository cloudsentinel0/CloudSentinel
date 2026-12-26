"""What is open to people outside the account?"""

from cloudsentinel.answers import Answer
from cloudsentinel.engine.rules import Open, Options

from .base import Look, question
from .permissions import anyone, kind_of


@question("anyone_can", "action", "thing", say="Anyone may {0} {1}")
class AnyoneCan:
    """It works without signing in."""

    @staticmethod
    def find(look: Look, args: Open) -> Options:
        action, thing = args
        assert action is not None  # noqa: S101 - every step writes it down
        things = Options(((thing,),)) if thing else look.all(kind_of(action))
        return Options(tuple((action, t) for (t,) in things.rows), things.not_read)

    @staticmethod
    def check(look: Look, action: str, thing: str) -> Answer:
        return anyone(look, action, thing)
