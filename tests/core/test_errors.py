from cloudsentinel.errors import UserProblem


def test_a_problem_says_what_happened_and_what_to_do() -> None:
    problem = UserProblem("signed_out", "Your sign-in has ended.", "Sign in again.", "aws login")
    assert str(problem) == "Your sign-in has ended. Sign in again."
    assert (problem.code, problem.command) == ("signed_out", "aws login")
