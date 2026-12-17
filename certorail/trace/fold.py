"""Folding touched paths into the grants a policy author would write: the *unit* is the grain.

Bottom up over the trie of touched paths, a directory is proposed whole (``dir/**``) when it is
a unit (an install prefix, a project root, a versioned or hash-named directory), a store of units
(three or more touched in it: crates in a registry, packages in ``node_modules``), or when the run
covered it (listed it, or touched at least two and at least half of its children, each a leaf or
folded itself, none of them a unit: two interpreters do not merge upward into their directory). It
is never proposed whole when it is a ceiling: the stability model's fixed names (``/``, the
top-level directories, ``$HOME``), home's dot directories, and every ancestor of the sandbox root,
the toolchain and home. Writes have one more stop: a fold never rises above the highest directory
the run itself made or wrote a file straight into. Everything else stays an exact path, and every
line says why it is there.
"""
import pathlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from certorail.sandbox.facts import Facts, Kind
from certorail.sandbox.grants import within
from certorail.sandbox.stable import StableNames

__all__ = ["Evidence", "Exact", "Grain", "Proposal", "Subtree", "fold"]

MARKERS = frozenset({"pyvenv.cfg", "pyproject.toml", "Cargo.toml", "package.json", "lakefile.lean", "lakefile.toml", ".git"})
VERSIONED = re.compile(r"\d+\.\d+")
HASHED = re.compile(r"(^|[-_.])[0-9a-f]{12,}($|[-_.])")   # a hash, or a name fingerprinted with one (index.crates.io-1949cf8c6b5b557f)
STORE = 3   # this many units touched under one directory, and the directory is the grain


@dataclass(frozen=True)
class Evidence:
    paths: int        # touched paths at or below the line
    reason: str       # why it folded, or what the exact path was for


@dataclass(frozen=True)
class Exact:
    path: pathlib.Path
    evidence: Evidence


@dataclass(frozen=True)
class Subtree:
    path: pathlib.Path
    evidence: Evidence


type Proposal = Exact | Subtree


@dataclass(frozen=True)
class Grain:
    """What folding may rise to on this machine: the ceilings it never reaches, by the stability
    model's names and the directories named here; the units it folds whole, by what the facts show
    in them; the kernel trees (*shallow*: ``/sys``), no user's data, granted at their second level
    (``/sys/devices/system/**``) -- still narrower than the read-only ``/sys`` a container gets."""

    facts: Facts
    names: StableNames
    ceilings: frozenset[pathlib.Path]
    shallow: frozenset[pathlib.Path] = frozenset({pathlib.Path("/sys")})

    def is_ceiling(self, d: pathlib.Path) -> bool:
        return d == pathlib.Path("/") or self.names.fixed(d) or d in self.ceilings

    def is_shallow_cut(self, d: pathlib.Path) -> bool:
        return any(d != s and d.parent != s and within(d, s) and len(d.parts) == len(s.parts) + 2 for s in self.shallow)

    def unit(self, d: pathlib.Path) -> str | None:
        """Why *d* is a unit, or None."""
        names = set(self.facts.children(d))
        if "bin" in names and names & {"lib", "lib64", "include"}:
            return "an install prefix (bin and lib)"
        marks = sorted(names & MARKERS)
        if marks:
            return f"a project root ({marks[0]})"
        if VERSIONED.search(d.name) is not None:
            return "a versioned name"
        if HASHED.search(d.name) is not None:
            return "a hash-named entry: a fingerprint that can change, so the directory above may be the stable name"
        return None


@dataclass
class _Node:
    path: pathlib.Path
    hit: bool = False
    children: dict[str, "_Node"] = field(default_factory=dict)

    def below(self) -> int:
        return int(self.hit) + sum(c.below() for c in self.children.values())


def _trie(paths: Iterable[pathlib.Path]) -> _Node:
    root = _Node(pathlib.Path("/"))
    for p in paths:
        node = root
        for name in p.parts[1:]:
            node = node.children.setdefault(name, _Node(node.path / name))
        node.hit = True
    return root


def fold(paths: Iterable[pathlib.Path], grain: Grain, *, listed: frozenset[pathlib.Path] = frozenset(),
         created: frozenset[pathlib.Path] = frozenset(), writing: bool = False) -> list[Proposal]:
    """The grants proposing *paths*, folded by *grain*. *listed*: the directories the run read the
    names of; *created*: what it made. With *writing*, the write stop applies."""
    facts = grain.facts
    touched = set(paths)

    def is_dir(p: pathlib.Path) -> bool:
        return facts.kind(p) is Kind.DIRECTORY

    def write_stop(node: _Node) -> bool:
        made = node.path in created
        wrote_into = any(c.hit and not is_dir(c.path) for c in node.children.values())
        return not (made or wrote_into)

    def coverage(node: _Node, kids_folded: list[bool]) -> str | None:
        kids = node.children
        existing = facts.children(node.path)
        units = sum(1 for c in kids.values() if is_dir(c.path) and grain.unit(c.path) is not None)
        if units >= STORE:
            return f"a store of units: {units} touched"   # crates in a registry, packages in node_modules, a cache of hashes
        if units:
            return None   # units never merge upward: two interpreters do not make their directory the grant
        if node.path in listed:
            return "listed"   # the run read its names, then some of what they name: the directory is the grant
        if not all(kids_folded):
            return None
        if len(kids) >= 2 and existing and 2 * len(kids) >= len(existing):
            return f"{len(kids)} of {len(existing)} entries touched"
        return None

    def visit(node: _Node) -> tuple[list[Proposal], bool]:
        sub = [visit(c) for c in node.children.values()]
        lines = [g for gs, _ in sub for g in gs]
        kids_folded = [f for _, f in sub]
        if not is_dir(node.path):
            # a file, a link, a node: exact. Reached below a touched path only when the host
            # changed under the run; then the parent decides
            if node.hit:
                return [Exact(node.path, Evidence(1, "written" if writing else "read"))], True
            return lines, bool(lines) and all(kids_folded)
        if not grain.is_ceiling(node.path) and not (writing and write_stop(node)):
            why = "a kernel tree, granted at its second level" if grain.is_shallow_cut(node.path) else grain.unit(node.path)
            if why is None:
                why = coverage(node, kids_folded)
            if why is not None:
                return [Subtree(node.path, Evidence(node.below(), why))], True
        if node.hit:
            lines.insert(0, Exact(node.path, Evidence(1, "listed" if node.path in listed else "its own entry")))
        return lines, False

    lines, _ = visit(_trie(touched))
    return lines
