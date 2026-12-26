"""Breaks the rules of the page, one at a time: `uv run python tools/break_web.py`. Needs web/node_modules."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from breaking import MOST_SECONDS, Break

WEB = Path(__file__).resolve().parent.parent / "web"
C, S, A, G, Y = "api/client.ts", "api/session.ts", "App.tsx", "parts/Bar.tsx", "styles.css"
T, N, P = "screens/start/Start.tsx", "parts/names.ts", "parts/Button.tsx"
Q, W = "api/queries.ts", "screens/start/words.ts"
R, U, X, AGO, K, SUM = (
    "screens/read/Read.tsx",
    "screens/read/words.ts",
    "screens/Top.tsx",
    "parts/when.ts",
    "parts/Copy.tsx",
    "screens/words.ts",
)
MAP, ACC, FIRST = "map/ScanMap.tsx", "screens/Access.tsx", "screens/start/FirstTime.tsx"
PROB = "parts/Problem.tsx"
E, L, V, M = "api/events.ts", "screens/scan/Scan.tsx", "screens/scan/words.ts", "parts/numbers.ts"
NEAR = {
    C: "src/api/client.test.ts",
    S: "src/api/session.test.ts",
    A: "src/App.test.tsx",
    G: "src/rules.test.ts",
    Y: "src/colours.test.ts",
    **dict.fromkeys((T, P, Q, W, ACC, FIRST, PROB), "src/screens/start/Start.test.tsx"),
    N: "src/parts/names.test.ts",
    E: "src/api/events.test.ts",
    **dict.fromkeys((L, V, MAP), "src/screens/scan/Scan.test.tsx"),
    M: "src/parts/numbers.test.ts",
    **dict.fromkeys((R, U, K), "src/screens/read/Read.test.tsx"),
    X: "src/screens/Top.test.tsx",
    AGO: "src/parts/when.test.ts",
    SUM: "src/screens/read/Read.test.tsx",
}

BREAKS = [
    Break("any refusal counts as a lost connection", C, ' && error.problem.code === "locked"', ""),
    Break("nobody hears of a lost connection", C, "for (const tell of listeners) tell();", "{}"),
    Break(
        "no answer is an unknown error", C, 'throw new NotRunning("no answer", { cause });', "throw cause;"
    ),
    Break("anybody's error is shown", C, "if (!isProblem(answer.error))", "if (!answer.error)"),
    Break("a refusal looks like data", C, "if (answer.response.ok)", "if (answer.response.status < 500)"),
    Break("nobody can stop listening", C, "return () => listeners.delete(listener);", "return () => true;"),
    Break("the code stays in the address", S, "  history.replaceState(", "  void ("),
    Break("the page's own address is lost", S, "location.pathname + location.search", '"/"'),
    Break("the code is sent again after it worked", S, "      forget(sent); // it works once\n", ""),
    Break("an old link takes the new code with it", S, "if (code === sent) code = null;", "code = null;"),
    Break("the slow old link wins", S, "  if (mine !== turn) return;\n", ""),
    Break("a new link in the same tab does nothing", S, "    if (takeCode()) void connect();\n", ""),
    Break("tries only once", S, 'if (found.kind === "not_running") setTimeout', "if (turn < 0) setTimeout"),
    Break(
        "a refusal is tried again", S, 'if (found.kind === "not_running")', 'if (found.kind !== "connected")'
    ),
    Break(
        "blocked cookies look like a refusal",
        S,
        'if (entered && error.problem.code === "locked")',
        "if (!sent)",
    ),
    Break("a lost connection goes unnoticed", S, 'if (session.kind === "connected") void connect();', ""),
    Break(
        "a lost connection is believed at once",
        S,
        'if (session.kind === "connected") void connect();',
        'become({ kind: "refused", what: "", do: "" });',
    ),
    Break("the page isn't told", S, "  for (const tell of listeners) tell();\n", ""),
    Break("the wait shows at once", A, "useState(false)", "useState(true)"),
    Break("the wait never shows", A, "show(true), 300", "show(true), 30_000"),
    Break("the refusal has no words", A, "{session.do}", ""),
    Break("a colour outside styles.css", G, "stroke-violet-up", "stroke-[#8b50f5]"),
    Break("Tailwind's own colours", G, "stroke-violet-up", "stroke-purple-500"),
    Break("a promise", A, "This page keeps trying", "This page is secure"),
    Break("something from outside", Y, '@import "tailwindcss";', '@import "https://example.com/a.css";'),
    Break("a part that knows the backend", G, 'from "./Glass";', 'from "../parts/Glass";'),
    Break("words too dark to read", Y, "--color-muted: #a19eb8", "--color-muted: #6d6a85"),
    Break("a button too light to read", Y, "--color-violet: #7b3aee", "--color-violet: #a884ff"),
    # The Start page
    Break("an app that was closed goes unnoticed", C, "error instanceof NotRunning || ", ""),
    Break("AWS is asked before a choice", Q, "enabled: profile !== null", "enabled: true"),
    Break("the answer for one profile counts for all", Q, '["check", profile?.name]', '["check"]'),
    Break("the check asks for another region", Q, 'profile?.region ?? "us-east-1"', '"us-east-1"'),
    Break("a region is chosen for the person", T, "setRegion(null);", 'setRegion("eu-west-1");'),
    Break("the region stays when the profile changes", T, "setRegion(null);", ""),
    Break("switched-off regions can be chosen", T, "                  .filter((one) => one.on)\n", ""),
    Break("half a region is enough", T, "!region || !isRegion(region)", "!region"),
    Break("nobody says what is missing", T, "            {missing}\n", ""),
    Break("a grey button works", P, "onClick={waits ? undefined : onClick}", "onClick={onClick}"),
    Break("the running scan can't be reached", T, "onClick={() => show(running)}", "onClick={() => {}}"),
    Break("the command is missing", T, " command={trouble.command}", ""),
    Break("no second check", T, "check.error ? check.refetch : null", "null"),
    Break("no profile, and nobody says so", T, "profiles.data?.length === 0", "profiles.data?.length === -1"),
    Break("the warning about a strong sign-in is missing", T, "{known.hint}</span>", "</span>"),
    Break("the account number is hard to read", W, '"$1 $2 $3"', '"$1$2$3"'),
    Break("signs that hide stay hidden", N, "\\p{Cf}", ""),
    Break("long names aren't cut", N, "letters.length <= START + END + 1", "true"),
    Break("only the beginning of a name is left", N, '${letters.slice(-END).join("")}', ""),
    # The Scan page
    Break("an event that comes twice counts twice", E, "if (event.n <= now.heard && !last) continue;", ""),
    Break("the end of an old scan is dropped", E, " && !last) continue;", ") continue;"),
    Break(
        "calls are counted as settings",
        E,
        "answers.set(`${event.call} ${event.about}`",
        "answers.set(`${event.n}`",
    ),
    Break(
        "half an answer counts as read", E, 'new Set(["ok", "none"])', 'new Set(["ok", "none", "partial"])'
    ),
    Break("'there is none' counts as missed", E, 'new Set(["ok", "none"])', 'new Set(["ok"])'),
    Break(
        "any missing answer is a refusal",
        E,
        'if (status === "denied") refused',
        "if (!ANSWERED.has(status)) refused",
    ),
    Break(
        "slowed down for ever",
        E,
        "        now.calls += 1;\n        now.slowed = null;",
        "        now.calls += 1;",
    ),
    Break("the stream stays open after the end", E, "if (story.end) stop();", ""),
    Break("the stream stays open while nobody looks", E, "document.hidden ? close() : open()", "open()"),
    Break("every hiccup is told", E, "const HICCUP = 1000", "const HICCUP = 0"),
    Break("the connection is back, and nobody says so", E, "source.onopen = found;", ""),
    Break("nobody asks why the stream is gone", E, "    gone();\n", ""),
    Break("no new stream after the browser gave up", E, "retry = window.setTimeout(open, AGAIN);", ""),
    Break("Stop can be pressed twice", L, "waits={stopping}", "waits={false}"),
    Break("nobody says that it stops", L, 'stopping\n      ? "Stopping.', 'false\n      ? "Stopping.'),
    Break("the problem isn't shown", L, "      {problem && (", "      {false && problem && ("),
    Break("refusals go unsaid", L, "{refused > 0 && (", "{refused < 0 && ("),
    Break("the scan is over and still busy", L, "const busy = !end && ", "const busy = "),
    Break("missed settings go unsaid", SUM, "  missed\n", "  !missed\n"),
    Break("a stopped scan looks complete", V, 'if (end.kind === "stopped")', 'if (end.kind === "failed")'),
    Break("no servers is said although there is one", V, "if (seen.server) return all;", ""),
    Break(
        "only what is on the map is counted",
        E,
        "now.seen = event.seen;",
        "now.seen = { server: event.things.length };",
    ),
    Break("a comma is missing", M, 'n.toLocaleString("en-US")', "String(n)"),
    # What we read, and the bar
    Break("the gaps are missing", R, "<Gaps gaps={gaps} />", ""),
    Break("the reason is missing", R, "{gap.cause}</span>", "</span>"),
    Break("the permission is missing", R, "{gap.permission && (", "{false && ("),
    Break("a gap's name hides signs", R, "{visible(gap.what)}", "{gap.what}"),
    Break("missed calls look answered", R, "{line.missed.toLocaleString", "{line.answered.toLocaleString"),
    Break("an unfinished scan looks complete", R, "{unfinished && ", "{false && "),
    Break("the state of another account counts", R, "one.id === account", "true"),
    Break(
        "no answer is called a refusal",
        U,
        "not_read.filter((gap) => gap.refused).map((gap) => gap.count));\n  const other",
        "not_read.map((gap) => gap.count));\n  const other",
    ),
    Break(
        "a gap counts once, however many it stands for",
        U,
        "not_read.filter((gap) => !gap.refused).map((gap) => gap.count)",
        "not_read.filter((gap) => !gap.refused).map(() => 1)",
    ),
    Break("almost nothing was read, and nobody says so", U, "> 4 * answered(coverage)", "< 0"),
    Break("the policy allows everything", U, "Action: permissions", 'Action: "*"'),
    Break("copying failed, and nobody says so", K, 'become("refused");', ""),
    Break("the text isn't selected", K, "box?.select()", "undefined"),
    Break("a second scan is offered while one runs", X, "{here && !running && ", "{here && "),
    Break(
        "the bar leads to an older result",
        X,
        "a.last_scan.started_at < b.last_scan.started_at",
        "a.last_scan.started_at > b.last_scan.started_at",
    ),
    Break("an old result looks new", X, 'old(at, now) ? "text-honey"', 'old(at, now) ? "text-soft"'),
    Break("the bar never hears that the scan ended", Q, "? 3000", "? false"),
    Break("the bar asks for ever", Q, "? 3000\n        : false", "? 3000\n        : 3000"),
    Break("a clock that is behind", AGO, "if (past < MINUTE)", "if (past < MINUTE && past >= 0)"),
    # The map while it reads
    Break("no map", L, "story.things.length > 0 && <ScanMap", "story.things.length < 0 && <ScanMap"),
    Break(
        "a shared role stands there once per server",
        MAP,
        "one.of[0] === thing.id",
        "one.of.includes(thing.id)",
    ),
    Break("nobody hears that a role is shared", MAP, "thing.of.length > 1 ? `", "thing.of.length > 9 ? `"),
    Break("nobody hears that there are more", MAP, "{hidden.length > 0 && ", "{hidden.length > 99 && "),
    Break(
        "a line for the first connection only",
        MAP,
        "thing.of.map((of) =>",
        "thing.of.slice(0, 1).map((of) =>",
    ),
    Break("as much glass as there are things", MAP, "MOST_GLASS = 10", "MOST_GLASS = 99"),
    # The first visit, and "Set up read access"
    Break("nobody hears that nothing was found again", FIRST, 'note("nothing");', 'note("no");'),
    Break(
        "the wrong command for the kind of sign-in", FIRST, 'text="aws configure sso"', 'text="aws configure"'
    ),
    Break("half a number goes into the commands", ACC, "/^\\d{12}$/", "/^\\d{1,12}$/"),
    Break("anything can be typed as a number", ACC, '.replace(/\\D/g, "")', ""),
    Break("the root user as the source of a role", ACC, "(!root && profile)", "profile"),
    Break("nobody tells the root user", ACC, 'root ? " The root user', '!root ? " The root user'),
    Break("two profiles with one name", ACC, "taken.includes(name)", "!name"),
    Break("the role lets somebody else in", ACC, "arn:aws:iam::${account}:root", "*"),
    Break(
        "the role gets another policy",
        ACC,
        "${account}:policy/CloudSentinelRead",
        "aws:policy/ReadOnlyAccess",
    ),
    Break(
        "what is copied isn't the policy",
        ACC,
        "copy: `aws iam create-policy",
        "copy: `echo aws iam create-policy",
    ),
    Break("the root user gets no way out", T, "{root && (", "{false && ("),
    Break("two things to read at once", T, "{!trouble && (", "{(!trouble || trouble) && ("),
    Break("the rest of the problem is lost", PROB, "{rest} {props.next}", "{props.next}"),
    Break(
        "no way out when AWS refuses almost everything",
        R,
        "{almostNothing(coverage.data) && (",
        "{false && (",
    ),
    Break("another year isn't said", AGO, "year(at) !== year(new Date(now))", "false"),
]


def _copy_in(folder: str) -> Path:
    copy = Path(folder).resolve() / "web"
    shutil.copytree(WEB, copy, ignore=shutil.ignore_patterns("node_modules"))
    (copy / "node_modules").symlink_to(WEB / "node_modules")
    policy = Path("src/cloudsentinel/collect/scanner-policy.json")  # the page shows this very file
    (copy.parent / policy).parent.mkdir(parents=True)
    shutil.copy(WEB.parent / policy, copy.parent / policy)
    return copy


def works_unbroken() -> bool:
    """A test that fails with nothing broken proves nothing."""
    with tempfile.TemporaryDirectory() as folder:
        return _vitest(_copy_in(folder), "") == "NOT NOTICED"


def noticed(b: Break) -> str | None:
    with tempfile.TemporaryDirectory() as folder:
        copy = _copy_in(folder)
        file = copy / "src" / b.file
        text = file.read_text()
        if text.count(b.old) != 1:
            return f"the text to break stands there {text.count(b.old)} times"
        file.write_text(text.replace(b.old, b.new))
        for tests in (NEAR[b.file], ""):  # where it is most likely tested goes first, that is quicker
            answer = _vitest(copy, tests)
            if answer is None or answer != "NOT NOTICED":
                break
    return answer


def _vitest(copy: Path, tests: str) -> str | None:
    try:
        done = subprocess.run(
            [str(copy / "node_modules" / ".bin" / "vitest"), "run", *([tests] if tests else [])],
            cwd=copy,
            env={**os.environ, "NO_COLOR": "1"},
            capture_output=True,
            text=True,
            check=False,
            timeout=MOST_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return "a test ran for ever, or too long"
    if done.returncode == 0:
        return "NOT NOTICED"
    # a file that can't be loaded fails too, and proves nothing
    return None if re.search(r"Tests +\d+ failed", done.stdout) else "the tests didn't run"


if __name__ == "__main__":
    if not works_unbroken():
        sys.exit("the tests fail although nothing is broken")
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(noticed, BREAKS))
    for one, problem in zip(BREAKS, results, strict=True):
        if problem:
            print(f"{problem}: {one.what} ({one.file})")
    print(f"{len(BREAKS)} rules broken, {results.count(None)} noticed")
    sys.exit(0 if all(r is None for r in results) else 1)
