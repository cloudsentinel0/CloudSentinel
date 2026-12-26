"""Runs every offline check side by side. No AWS account, no network, no project code.
Usage, from docs/redesign/reference:
  uv run --no-project --with pyyaml --with boto3 --with "fastapi[standard]" --with httpx python checks/run_all.py"""
import os, pathlib, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
here = pathlib.Path(__file__).resolve().parent; ref = here.parent; research = ref.parent / "research"
JOBS = [
    ("lab: paths found end to end", ["run_lab.py"]),
    ("lab: one change at a time, refused calls", ["twins.py"]),
    ("lab: fixes", ["fixes.py"]),
    ("lab: answers have AWS's exact shape", ["checks/shape_check.py"]),
    ("permissions: 139 cases", ["iam_reference.py", str(research / "iam-cases.json")]),
    ("permissions: broken rules are noticed", ["checks/mutate_iam.py"]),
    *[(f"permissions: random policies, part {i + 1}", ["checks/iam_random.py", "2500", str(20261224 + i)]) for i in range(8)],
    ("network: cases", ["check_network.py", str(research / "network-cases.json")]),
    ("network: broken versions are noticed", ["checks/mutate_network.py"]),
    ("attack steps: the rule file", ["check_steps.py", "steps.yaml"]),
    ("search: toy account, 2,048 settings", ["toy_check.py", "toy_account.py"]),
    ("search: same answer in any order", ["checks/order_check.py", "2000"]),
    ("collector: every planned call exists", ["checks/catalog_check.py"]),
    ("collector: the scanner's own policy", ["make_policy.py"]),
    ("collector: rules ask for what they need", ["follow.py"]),
    ("collector: logins never reach the disk", ["checks/redact_check.py"]),
    ("storage: EC2 today, S3 tomorrow", ["checks/store_check.py"]),
    ("storage: broken joining rules are noticed", ["checks/mutate_store.py"]),
    ("local API door", ["checks/api_check.py"]),
]


def run(job):
    name, args = job; t = time.time()
    r = subprocess.run([sys.executable, *args], cwd=ref, capture_output=True, text=True)
    lines = [l for l in (r.stdout + r.stderr).strip().splitlines() if l.strip()]
    return name, r.returncode, time.time() - t, lines


with ThreadPoolExecutor(max(2, (os.cpu_count() or 4) - 2)) as pool:
    order = sorted(JOBS, key=lambda j: "random policies" not in j[0])     # the slow ones first, side by side
    done = dict(zip([j[0] for j in order], pool.map(run, order)))
    rows = [done[j[0]] for j in JOBS]
for name, code, sec, lines in rows:
    print(f"{'ok  ' if code == 0 else 'FAIL'} {sec:5.1f}s  {name}: {lines[-1][:150] if lines else ''}")
    if code: print("\n".join("        " + l for l in lines[-12:]))
sys.exit(any(code for _, code, _, _ in rows))
