"""One question with its answer and its proof."""

from typing import Literal

from cloudsentinel.answers import Answer, Proof, Value
from cloudsentinel.engine import result
from cloudsentinel.knowledge.questions import QUESTIONS

from .gaps import Gaps
from .things import Things

ANSWERS: dict[Value, Literal["allowed", "unknown", "denied"]] = {
    Value.ALLOWED: "allowed",
    Value.UNKNOWN: "unknown",
    Value.DENIED: "denied",
}
# What the findings ask. They have no question of their own among the attack steps
OF_FINDINGS = {
    "group_open": "{0} lets everyone in",
    "names_nobody": "{0} names somebody who was deleted",
    "aws_calls_it_public": "What AWS says about {0}",
}


class Checks:
    def __init__(self, things: Things, gaps: Gaps) -> None:
        self.things, self.gaps = things, gaps

    def make(self, question: str, args: tuple[str, ...], answer: Answer, who: str = "") -> result.Check:
        """`who`: somebody narrower than the whole internet."""
        say = QUESTIONS[question].say if question in QUESTIONS else OF_FINDINGS[question]
        words = [self.things.shown(a) for a in args]
        if question == "reaches" and who:
            words[0] = who
        return self.plain(question, say.format(*words), answer)

    def plain(self, question: str, say: str, answer: Answer) -> result.Check:
        return result.Check(
            question=question,
            say=say,
            answer=ANSWERS[answer.value],
            proofs=[self.proof(p) for p in answer.because],
            missing=[self.gaps.shown(m) for m in answer.missing],
        )

    def proof(self, proof: Proof) -> result.Proof:
        source = self.gaps.source(proof.ask)
        return result.Proof(
            text=proof.text,
            ask=proof.ask,
            pointer=proof.pointer,
            reply_id=source.id if source else None,
            read_at=source.read_at if source else None,
        )
