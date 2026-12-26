"""The plan lists 188 edge cases (docs/redesign/plan/12-tests.md, section 8). None may be forgotten.

A test that covers one says so: `@pytest.mark.row(41)`, in web tests `test("row 172: ...")`.
When a step is done, its number goes into STEPS_DONE. From then on each of its rows needs such a test, in the
file that the table names.
"""

import ast
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).parent.parent
TABLE = ROOT / "docs" / "redesign" / "plan" / "12-tests.md"

STEPS_DONE = {1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17}


@dataclass(frozen=True, slots=True)
class Row:
    number: int
    case: str
    files: tuple[str, ...]  # empty: checked by hand
    steps: frozenset[int]


def read_rows(text: str) -> list[Row]:
    section = text.split("\n## 8. ")[1].split("\n## ")[0]
    rows = []
    for line in section.splitlines():
        if not re.match(r"\| \d+ \|", line):
            continue
        number, case, _, test, steps = (cell.strip() for cell in line.strip("|").split("|"))
        files = tuple(
            f"web/test/browser/{name[5:]}.spec.ts" if name.startswith("web: ") else f"tests/{name}.py"
            for name in re.findall(r"`([^`]+)`", test)
        )
        rows.append(Row(int(number), case, files, frozenset(int(s) for s in steps.split(","))))
    return rows


def covered(root: Path) -> set[tuple[str, int]]:
    """(file, row) for every test that names a row."""
    found: set[tuple[str, int]] = set()
    for file in (root / "tests").rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text())):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "row"
            ):
                numbers = [a.value for a in node.args if isinstance(a, ast.Constant)]
                found |= {(str(file.relative_to(root)), n) for n in numbers if isinstance(n, int)}
    for file in (root / "web" / "test").rglob("*.spec.ts"):
        for number in re.findall(r"""test\(\s*["'`]row (\d+):""", file.read_text()):
            found.add((str(file.relative_to(root)), int(number)))
    return found


def missing(rows: list[Row], done: set[int], found: set[tuple[str, int]]) -> list[str]:
    """A row of steps 4 and 9 needs one of its files after step 4, and all of them after step 9."""
    bad = []
    for row in rows:
        without = [f for f in row.files if (f, row.number) not in found]
        started, finished = bool(row.steps & done), row.steps <= done
        if row.files and ((finished and without) or (started and len(without) == len(row.files))):
            bad.append(f"row {row.number} ({row.case}) has no test in {', '.join(without)}")
    return bad


def test_every_row_can_be_read() -> None:
    assert [row.number for row in read_rows(TABLE.read_text())] == list(range(1, 189))


def test_every_row_of_a_finished_step_has_a_test() -> None:
    assert missing(read_rows(TABLE.read_text()), STEPS_DONE, covered(ROOT)) == []


def test_a_row_without_a_test_is_noticed(tmp_path: Path) -> None:
    rows = read_rows(
        "\n## 8. Rows\n"
        "| 1 | No sign-in | Text | `collect/test_session`, `web: start` | 4, 9 |\n"
        "| 2 | New computer | Works | by hand | 4 |\n"
        "| 3 | Later | Text | `api/test_x` | 8 |\n"
        "\n## 9. Next\n| 4 | Not a row | Text | `a` | 4 |\n"
    )
    assert [row.number for row in rows] == [1, 2, 3]
    assert missing(rows, {1}, set()) == []
    assert len(missing(rows, {4}, set())) == 1

    (tmp_path / "tests" / "collect").mkdir(parents=True)
    (tmp_path / "tests" / "collect" / "test_session.py").write_text(
        "@pytest.mark.row(1)\ndef test_a(): ...\n"
    )
    assert missing(rows, {4}, covered(tmp_path)) == []
    assert missing(rows, {4, 9}, covered(tmp_path)) == [
        "row 1 (No sign-in) has no test in web/test/browser/start.spec.ts"
    ]

    (tmp_path / "web" / "test" / "browser").mkdir(parents=True)
    (tmp_path / "web" / "test" / "browser" / "start.spec.ts").write_text(
        'test("row 1: no sign-in", () => {})'
    )
    assert missing(rows, {4, 9}, covered(tmp_path)) == []
