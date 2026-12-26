"""Problems that a person can solve. Everything else that goes wrong is a bug and says so.

The third kind, `NotRead`, lives in answers.py, because it turns into an answer and not into a message.
"""

from typing import Self

from pydantic import BaseModel, ConfigDict


class UserProblem(Exception):
    """Shown as text: what happened, and what to do now. Knows nothing about HTTP or the terminal."""

    def __init__(
        self, code: str, what: str, do: str, command: str | None = None, *, scan: str | None = None
    ) -> None:
        super().__init__(f"{what} {do}")
        self.code = code  # for the page, never shown: "signed_out"
        self.what = what  # "Your AWS sign-in has ended."
        self.do = do  # "Sign in again in the terminal, then start the scan again."
        self.command = command  # something to copy: "aws sso login --profile work"
        self.scan = scan  # the scan that is in the way, only for "scan_running"


class Problem(BaseModel):
    """The one shape of every error that leaves the backend: in replies, in live events and saved with a scan."""

    model_config = ConfigDict(frozen=True)

    code: str
    what: str
    do: str
    command: str | None = None
    scan: str | None = None
    ref: str | None = None  # the number in the log, only for "bug"

    @classmethod
    def of(cls, problem: UserProblem) -> Self:
        return cls(
            code=problem.code, what=problem.what, do=problem.do, command=problem.command, scan=problem.scan
        )

    @classmethod
    def bug(cls, ref: str) -> Self:
        """Says nothing about what broke. The text of an exception may hold a policy or a key."""
        return cls(
            code="bug",
            what=f"Something broke on our side. Number {ref}, the details are in the log.",
            do="Try again. If it happens again, report that number.",
            ref=ref,
        )
