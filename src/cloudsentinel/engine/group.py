"""Paths that are alike become one row on the screen. Nothing is hidden: the row opens."""

from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass

from .result import Kind, Path, Thing

SERVERS = 2  # two servers that lead to the same thing: both must be closed
TARGETS = 3  # two buckets behind one server are still two rows
OF_A_GROUP = "/server-group/"  # in the stable ID of a server that a group keeps alive


@dataclass(frozen=True, slots=True)
class Group:
    title: str
    paths: tuple[str, ...]  # variant_keys, in the order of the list


def groups(paths: Iterable[Path]) -> list[Group]:
    """A path is in one group at most."""
    left = list(paths)
    found: list[Group] = []

    def fold(alike: Callable[[Path], Hashable], least: int, title: Callable[[list[Path]], str]) -> None:
        nonlocal left
        same: dict[Hashable, list[Path]] = defaultdict(list)
        for path in left:
            same[alike(path)].append(path)
        folded = [some for key, some in same.items() if key is not None and len(some) >= least]
        found.extend(Group(title(some), tuple(p.variant_key for p in some)) for some in folded)
        gone = {p.variant_key for some in folded for p in some}
        left = [p for p in left if p.variant_key not in gone]

    fold(_but_for_the_server, SERVERS, _through_servers)
    fold(_but_for_the_target, TARGETS, _to_targets)
    return found


def _but_for_the_server(path: Path) -> Hashable:
    servers = {t.id for t in _things(path) if t.kind is Kind.SERVER}
    if len(servers) != 1:
        return None
    others = tuple((s.rule, *(t.id for t in (s.source, s.target) if t.id not in servers)) for s in path.steps)
    return path.start.id, others, path.accepted is None


def _but_for_the_target(path: Path) -> Hashable:
    *way, last = path.steps
    if not way:
        return None
    before = tuple((s.rule, s.source.id, s.target.id) for s in way)
    return path.start.id, before, last.rule, last.source.id, path.target.kind, path.accepted is None


def _through_servers(paths: list[Path]) -> str:
    end = paths[0].title.rpartition(" to ")[2]
    where = {t.stable_id for p in paths for t in _things(p) if t.kind is Kind.SERVER}
    if len(where) == 1 and OF_A_GROUP in (one := where.pop()):
        return f"Through {len(paths)} servers of the group {one.partition(OF_A_GROUP)[2]} to {end}"
    return f"Through {len(paths)} servers to {end}"


def _to_targets(paths: list[Path]) -> str:
    way = paths[0].title.rpartition(" to ")[0]
    return f"{way} to {len(paths)} {paths[0].target.kind.replace('_', ' ')}s"


def _things(path: Path) -> Iterable[Thing]:
    for step in path.steps:
        yield step.source
        yield step.target
