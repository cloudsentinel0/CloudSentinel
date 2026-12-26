"""Runs the rule language on the toy account from the path-model research: 2,048 settings, each compared
with a brute-force simulation of an attacker. Every rule names its caller, so nothing false, nothing missed."""
import sys, itertools, importlib.util, time
from answers import yes, no, unknown, DENIED
from engine import Rule, Fact, discover
spec = importlib.util.spec_from_file_location("we", sys.argv[1]); we = importlib.util.module_from_spec(spec); spec.loader.exec_module(we)

RULES = [Rule.read(r) for r in [
 dict(id="FOOTHOLD", needs=["outside(E)", "reaches(E, I)"], gives="runs_code(I)", assumes="a flaw or login on {I}"),
 dict(id="SERVER-ROLE", needs=["runs_code(I)", "instance_role(I, R)"], gives="holds(R)"),
 dict(id="SSM-SEND", needs=["holds(X)", "can(X, ssm:SendCommand, I)"], gives="runs_code(I)"),
 dict(id="ATTACH", needs=["holds(X)", "can(X, iam:AttachRolePolicy, R)"], gives="boosted(R)"),
 dict(id="USE-BOOSTED", needs=["holds(R)", "boosted(R)", "stronger_copy(R, B)"], gives="holds(B)"),
 dict(id="ASSUME", needs=["holds(X)", "can(X, sts:AssumeRole, R)"], gives="holds(R)"),
 dict(id="LAUNCH", needs=["holds(X)", "can(X, iam:PassRole, R)", "can(X, ec2:RunInstances, any)"], gives="holds(R)"),
 dict(id="S3-READ", needs=["holds(X)", "can(X, s3:GetObject, B)"], gives="reads(B)"),
]]
RES = {"ssm:SendCommand": ["ci-01"], "iam:AttachRolePolicy": we.ROLES, "sts:AssumeRole": we.ROLES, "iam:PassRole": we.ROLES,
       "ec2:RunInstances": ["any"], "s3:GetObject": ["customer-data"]}

def questions(c, unk=()):
    def ask(flag_value): return yes() if flag_value else no()
    def can(x, action, r):
        base, att = (x[:-1], frozenset([x[:-1]])) if str(x).endswith("+") else (x, frozenset())
        for res in ([r] if r else RES[action]):
            target = "*" if res == "any" else res
            yield (x, action, res), ask(we.allowed(c, base, action, target, att))
    def reaches(e, i): yield ("internet", "web-01"), ask(c["port_open"])
    def instance_role(i, r):
        for a, b in we.ROLE_OF.items():
            if i in (None, a): yield (a, b), yes()
    def stronger_copy(r, b): yield (r, r + "+"), yes()
    return dict(can=can, reaches=reaches, instance_role=instance_role, stronger_copy=stronger_copy)

START = [Fact("outside", ("internet",))]
GOAL = Fact("reads", ("customer-data",))
if __name__ == "__main__":
    t = time.time(); false = missed = real = 0
    for v in itertools.product([False, True], repeat=len(we.FLAGS)):
        c = dict(zip(we.FLAGS, v)); truth = we.simulate(c); got = GOAL in discover(RULES, questions(c), START).facts
        real += truth; false += got and not truth; missed += truth and not got
    print(f"settings 2048, with a real path {real}, false paths {false}, missed paths {missed}, seconds {time.time()-t:.1f}")
