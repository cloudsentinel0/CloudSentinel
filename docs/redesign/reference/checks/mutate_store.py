"""Break each joining rule on purpose. At least one of the twelve stories must notice."""
import subprocess, sys, tempfile, shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
HERE = Path(__file__).resolve().parents[1]
BREAK = [
 ("a refusal wipes out what we knew", 'if r["status"] in ("ok", "none") or old is None or old["status"] == "denied":', "if True:"),
 ("old facts are never read again", 'row["read_at"] < self.fresh_after(service)', "False"),
 ("everything is read again every time", 'row["read_at"] < self.fresh_after(service)', 'row["read_at"] < 10**10'),
 ("other services' facts are used again unasked", "stop_after=None, reuse=0)", "stop_after=None, reuse=HOUR)"),
 ("a scan that was cut off starts from zero", 'r["status"] in ("interrupted", "partial") and', "False and"),
 ("a finished scan counts as cut off", 'r["status"] in ("interrupted", "partial") and', ""),
 ("a new bucket inherits the old one's policy", 'or (b in born and seconds(born[b]) > out[key]["read_at"])', ""),
 ("accounts mix", "WHERE account_id = ? AND region", "WHERE ? <> '' AND region"),
 ("regions mix", "region IN (?, 'global')", "(region <> ? OR 1)"),
 ("IAM is read again for every region", '"global" if service in GLOBAL else region', "region"),
 ("old facts still count as confirmed", 'status="possible" if old else', 'status="confirmed" if old else'),
 ("one old fact weakens every path", "for k in used if k in known", "for k in known if k in known"),
 ("yesterday is not kept apart", "AND read_at <= ? ORDER", "AND read_at <> ? ORDER"),
 ("a dead scan stays 'running'", "SET status = 'interrupted'", "SET status = 'running'"),
]
def one(x):
    name, a, b = x
    with tempfile.TemporaryDirectory() as d:
        w = Path(d) / "m"; shutil.copytree(HERE, w, ignore=shutil.ignore_patterns("__pycache__"))
        t = (w / "store.py").read_text()
        if a not in t: return name, None
        (w / "store.py").write_text(t.replace(a, b))
        r = subprocess.run([sys.executable, "-B", "checks/store_check.py"], cwd=w, capture_output=True, text=True, timeout=60)
        return name, r.returncode != 0
with ThreadPoolExecutor(4) as pool: res = list(pool.map(one, BREAK))
for name, ok in res:
    if not ok: print("NOT NOTICED" if ok is False else "TEXT NOT FOUND", name)
print(f"{len(res)} broken versions, not noticed: {sum(not ok for _, ok in res)}")
sys.exit(any(not ok for _, ok in res))
