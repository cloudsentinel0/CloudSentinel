"""Breaks the rules of the local API, one at a time: `uv run python tools/break_api.py`."""

import sys

from breaking import Break, run

D, H, L, E = "api/door.py", "api/shell.py", "api/log.py", "api/events.py"
R, A, C = "api/runner.py", "api/app.py", "api/routes/scans.py"
S, M, V, B = "api/routes/session.py", "__main__.py", "collect/live.py", "store/db.py"
J, N = "scan.py", "api/schemas.py"
G, P, U, W = "account/coverage.py", "store/replies.py", "api/routes/accounts.py", "store/scans.py"

NEAR = {
    **dict.fromkeys((D, H, L, A, N), "tests/api/test_door.py"),
    **dict.fromkeys((E, C), "tests/api/test_events.py"),
    **dict.fromkeys((R, S, J), "tests/api/test_scans.py"),
    **dict.fromkeys((M, B), "tests/api/test_start.py"),
    V: "tests/collect/test_live.py",
    G: "tests/account/test_coverage.py",
    **dict.fromkeys((P, W), "tests/store/test_last_answers.py"),
    U: "tests/api/test_accounts.py",
}

BREAKS = [
    # The door
    Break(
        "a link works twice",
        D,
        "            self._code = None\n            self._session",
        "            self._session",
    ),
    Break("a link lasts for ever", D, " or self._clock() >= self._code_ends", ""),
    Break("any code fits", D, "if not right or", "if"),
    Break("no code yet, and an empty one fits", D, "self._code is not None and hmac", "hmac"),
    Break("any host", D, "        self.check_host(request)\n", ""),
    Break(
        "a host with the right beginning",
        D,
        'if request.headers.getlist("host") not in [[host] for host in self._hosts]:',
        'if not request.headers["host"].startswith("127.0.0.1"):',
    ),
    Break("any origin", D, "if origin not in self._origins and not", "if not self._origins and not"),
    Break(
        "no origin is fine for changes", D, "(origin is None and request.method in READS)", "(origin is None)"
    ),
    Break("reading needs an origin", D, "(origin is None and request.method in READS)", "False"),
    Break(
        "other sites may read",
        D,
        'not in {"same-origin", "none"}',
        'not in {"same-origin", "none", "cross-site"}',
    ),
    Break(
        "other local programs may read",
        D,
        'not in {"same-origin", "none"}',
        'not in {"same-origin", "none", "same-site"}',
    ),
    Break(
        "no cookie needed", D, "if self._session is None or not hmac", "if self._session is None and not hmac"
    ),
    Break(
        "no address check after the link",
        D,
        "        self.check_address(request)\n        shown",
        "        shown",
    ),
    Break("Vite is always welcome", D, "for p in (port, dev_port) if p}", "for p in (port, 5173) if p}"),
    Break("one cookie name for all ports", D, 'f"cs_session_{port}"', '"cs_session"'),
    Break("scripts may read the cookie", S, "httponly=True, ", ""),
    Break("the cookie goes along from other sites", S, 'samesite="strict"', 'samesite="lax"'),
    Break("the cookie goes along with files", S, 'path="/api"', 'path="/"'),
    Break("the session route doesn't check who asks", S, "        door.check_address(request)\n", ""),
    Break("routes without the door", A, "dependencies=[Depends(context.door)], ", ""),
    Break("the page comes under any name", A, "        door.check_host(request)\n", ""),
    Break("localhost stays", A, 'if request.headers["host"] == f"localhost:{door.port}":', "if False:"),
    # Every reply
    Break("no headers", H, "                headers.update(HEADERS)\n", ""),
    Break("replies stay in the browser's cache", H, 'KEEP if kept else "no-store"', "KEEP"),
    Break(
        "missing files are kept for a year",
        H,
        'startswith("/assets/") and status == 200',
        'startswith("/assets/")',
    ),
    Break("big bodies", H, " or int(length) > MOST_BYTES", ""),
    Break("bodies without a length", H, 'if b"transfer-encoding" in headers:', "if False:"),
    Break("code from elsewhere may run", H, "script-src 'self';", "script-src *;"),
    Break(
        "the log has the address",
        H,
        'route = scope.get("route")\n    if route is None:',
        'route = scope.get("route")\n    if True:\n        return scope["path"]\n    if route is None:',
    ),
    Break("the API describes itself", A, "openapi_url=None, docs_url=None", "docs_url=None"),
    # Errors
    Break(
        "the text of an error is in the log", L, 'return f"{type(error).__name__} at', 'return f"{error!r} at'
    ),
    Break("a bug gets two numbers", L, "        if isinstance(known, str):", "        if False:"),
    Break(
        "Python prints what we hide",
        L,
        "class _File(RotatingFileHandler):\n    def handleError",
        "class _File(RotatingFileHandler):\n    def another",
    ),
    Break(
        "libraries print to the terminal",
        L,
        "root.handlers = [others]",
        "root.handlers = [others, logging.StreamHandler()]",
    ),
    Break("the cause is left out", L, 'behind = f" after {_places(cause)}" if cause else ""', 'behind = ""'),
    Break(
        "input errors repeat the value",
        A,
        "what = f\"Missing or wrong: {', '.join(sorted(fields))}.\" if fields",
        "what = str(error.errors()) if fields",
    ),
    Break("every problem is a 409", A, "STATUS.get(error.code, OTHERWISE)", "OTHERWISE"),
    Break("204 becomes 404", A, "if error.status_code == 204:", "if False:"),
    Break(
        "any text is a region",
        N,
        'Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$", max_length=30)',
        "Field(max_length=30)",
    ),
    # Events
    Break(
        "a reload misses the beginning",
        E,
        "for event in self._events[after:]:",
        "for event in self._events[max(after, 1):]:",
    ),
    Break(
        "numbers start at 0", E, "                after += 1\n                yield", "                yield"
    ),
    Break(
        "never says that it is over", E, "return self.finished and after >= len(self._events)", "return False"
    ),
    Break("something comes after the end", E, "if not self.finished:", "if True:"),
    Break("streams outlive the app", E, "        self._closed = True", "        pass"),
    Break(
        "a high number hides the end",
        E,
        "return number if number <= len(self._events) else 0",
        "return number",
    ),
    Break("ignores where the browser was", C, 'text = last_event_id or ""', 'text = ""'),
    Break("odd numbers break it", C, "text.isascii() and text.isdigit()", "text.isdigit()"),
    # One scan at a time
    Break("two scans at once", R, "if self._run and self._run.running:", "if False:"),
    Break("two clicks at the same moment", R, "with self._starting:", "if True:"),
    Break("doesn't say which scan", R, "                    scan=self._run.id,\n", ""),
    Break(
        "Stop does nothing",
        R,
        "            run.stop.set()\n        return self.line(scan), stopping",
        "            pass\n        return self.line(scan), stopping",
    ),
    Break(
        "Stop ends another scan",
        R,
        "run is not None and run.id == scan and run.running",
        "run is not None and run.running",
    ),
    Break(
        "closing doesn't press Stop",
        R,
        "            run.stop.set()\n            run.events.close()",
        "            run.events.close()",
    ),
    Break(
        "closing leaves streams open",
        R,
        "            run.stop.set()\n            run.events.close()",
        "            run.stop.set()",
    ),
    Break(
        "a scan that never began hangs",
        R,
        "                finally:\n                    run.begun.set()",
        "                finally:\n                    pass",
    ),
    Break("services that aren't ready", R, "if service not in READY:", "if False:"),
    Break("an old failure looks like a stop", R, 'if line.status == "failed" and line.problem:', "if False:"),
    Break(
        "a running scan shows no rounds",
        R,
        "rounds=run.events.rounds if live and run else row.rounds",
        "rounds=row.rounds",
    ),
    Break("the log names things", R, "{event.call} {event.status}", "{event.about} {event.status}"),
    Break("the account is in the log", R, 'f"scan {event.scan} started"', 'f"scan {event.account} started"'),
    Break("the number isn't the one in the log", J, "Problem.bug(note(error))", 'Problem.bug("00000000")'),
    # Starting
    Break("open to the network", M, 'HERE = "127.0.0.1"', 'HERE = "0.0.0.0"'),
    Break(
        "shares a port with a program on all addresses",
        M,
        "        if _somebody_answers(port):\n            continue\n",
        "",
    ),
    Break("a named port is only a wish", M, "PORTS if wanted is None else [wanted]", "PORTS"),
    Break("the code is on a command line", M, "webbrowser.open(file.as_uri())", "webbrowser.open(link)"),
    Break("others can read the link file", M, '0o600), "w"', '0o644), "w"'),
    Break("the link file stays", M, "    timer.start()\n", ""),
    Break("an old link file is in the way", M, "    file.unlink(missing_ok=True)\n    with", "    with"),
    Break("says nothing when no browser opens", M, "    if not opened:", "    if False:"),
    Break(
        "Enter does nothing",
        M,
        "threading.Thread(target=wait_for_enter, args=(door,), daemon=True).start()",
        "pass",
    ),
    Break(
        "promises an Enter key that isn't there",
        M,
        "can_press_enter = sys.stdin is not None and sys.stdin.isatty()",
        "can_press_enter = True",
    ),
    Break("Ctrl+C waits for the streams", M, "        self._runner.close()  # live", "        # live"),
    Break("ends before the scan is saved", M, "        self._captured_signals.clear()", "        pass"),
    Break("doesn't wait for the scan", M, "        runner.wait(SCAN_MAY_FINISH)\n", ""),
    Break("says who made the server", M, "        server_header=False,\n", ""),
    Break("the second start doesn't know the port", M, "    store.listens_on(port)\n", ""),
    Break(
        "the second start doesn't say what to do",
        B,
        "Press Enter in its terminal for a new link, or choose",
        "Choose",
    ),
    # The way to AWS
    Break(
        "the reader doesn't know the regions",
        V,
        "regions=None if regions is None else {r.name: r.on for r in regions}",
        "regions=None",
    ),
    Break(
        "long waits are silent",
        V,
        "lanes = Lanes(waiting=lambda lane, seconds: progress(Waiting(lane=lane, seconds=round(seconds, 1))))",
        "lanes = Lanes()",
    ),
    # What we read
    Break(
        "half an answer counts as read",
        G,
        "if a.status not in COMPLETE], means)",
        "if a.status in {Status.DENIED}], means)",
    ),
    Break("missed calls aren't counted", G, "missed=len(inside) - len(came)", "missed=0"),
    Break(
        "what was refused is named as read",
        G,
        "came = [a.ask for a in inside if a.status in COMPLETE]",
        "came = [a.ask for a in inside]",
    ),
    Break(
        "a permission is offered against the organization",
        G,
        "helps = refused and refused_by(one.error_text) is None",
        "helps = refused",
    ),
    Break("a permission is offered when AWS was busy", G, "helps = refused and", "helps ="),
    Break("no answer is called a refusal", G, "refused = one.status is Status.DENIED", "refused = True"),
    Break("one line per bucket", G, "alike[_call(a.ask).name, why]", "alike[str(a.ask), why]"),
    Break("different reasons in one gap", G, "alike[_call(a.ask).name, why]", 'alike[_call(a.ask).name, ""]'),
    Break("the order changes", G, "sorted(answers, key=lambda a: _place(a.ask))", "answers"),
    Break("a long ARN stays long", G, 're.sub(r"\\barn:', 're.sub(r"\\bnever:'),
    Break("an older scan is mixed in", P, "if went_on else [scan]", "if before else [scan]"),
    Break("the cut-off scan is forgotten", P, '[before["id"], scan] if went_on else [scan]', "[scan]"),
    Break(
        "a scan that read nothing hides the good one",
        P,
        ' AND EXISTS (SELECT 1 FROM reply WHERE scan_id = scan.id) ORDER BY started_at DESC, rowid DESC LIMIT 1",\n            (account, region),',
        ' ORDER BY started_at DESC, rowid DESC LIMIT 1",\n            (account, region),',
    ),
    Break("the first answer wins", P, "last[ask] = Answer(", "last[ask] = last.get(ask) or Answer("),
    Break("a scan looks at itself for a cut-off one", P, "started, before=scan)", "started)"),
    Break(
        "an older scan stands for a region",
        U,
        ".setdefault(line.region, line)",
        ".update({line.region: line})",
    ),
    Break("never scanned looks like nothing missed", U, "if answers is None:", "if False:"),
]

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/api", NEAR))
