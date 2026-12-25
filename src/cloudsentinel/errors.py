"""Problems that a person can solve. Everything else that goes wrong is a bug and says so.

The third kind, `NotRead`, lives in answers.py, because it turns into an answer and not into a message.
"""


class UserProblem(Exception):
    """Shown as text: what happened, and what to do now. Knows nothing about HTTP or the terminal."""

    def __init__(self, code: str, what: str, do: str, command: str | None = None) -> None:
        super().__init__(f"{what} {do}")
        self.code = code  # for the page, never shown: "signed_out"
        self.what = what  # "Your AWS sign-in has ended."
        self.do = do  # "Sign in again in the terminal, then start the scan again."
        self.command = command  # something to copy: "aws sso login --profile work"
