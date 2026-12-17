"""From a run's trace to a rule's ``exec`` table: what the rule's policy-view jail lacks of what
the run touched, folded into grants (``fold``), with the media and devices the run used.

Subtraction is the jail compiler's own: the rule's grants under the policy view (``front.tool``),
with the rule's own mounts and devices left out so the proposal is the whole table, asked through
``state_at`` what each touched path already is there. What the jail gives every tool for free --
its scratch directory, ``/proc``, bubblewrap's minimal ``/dev``, the executable -- is subtracted
too. A device node opened under ``/dev`` goes to
``exec.devices``. A trace is one run and a lower bound: unite several (a cold run and a warm one),
then ``gaps`` on a run made under the proposed policy says what is still missing.
"""
import json
import pathlib
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, replace

from certorail.childjail import View
from certorail.policy import Policy, Program, Validation
from certorail.sandbox.facts import Facts, Kind
from certorail.sandbox.front import tool
from certorail.sandbox.grants import PolicyGrants, State, state_at, within
from certorail.sandbox.stable import expand
from certorail.trace.fold import Exact, Grain, Proposal, Subtree, fold
from certorail.trace.strace import Event, Op, Trace
from certorail.world import World

__all__ = ["AmbiguousRule", "Gap", "Suggestion", "find_rule", "gaps", "grain_for", "label", "render", "render_gaps", "suggest", "synthetic_rule"]

#: what bubblewrap's ``--dev /dev`` holds: a device opened there needs no grant
_MINIMAL_DEV = frozenset(f"/dev/{n}" for n in ("null", "zero", "full", "random", "urandom", "tty", "console", "ptmx"))
_MINIMAL_DEV_DIRS = (pathlib.Path("/dev/pts"), pathlib.Path("/dev/shm"), pathlib.Path("/dev/fd"), pathlib.Path("/dev/mqueue"))


@dataclass(frozen=True)
class Suggestion:
    rule: str
    traces: int
    mount_read: list[Proposal]
    mount_write: list[Proposal]
    devices: list[pathlib.Path]
    device_links: list[tuple[pathlib.Path, pathlib.Path]]   # links under /dev read on the way to a node (/dev/char/195:0)
    writes: int          # writes outside the scratch directory: write-fs
    tmp_writes: int      # of those, under /tmp with no TMPDIR set when recording
    connections: int     # network
    forks: int           # exec.spawn
    unread: int          # trace lines the parser could not read
    facts: Facts


class AmbiguousRule(Exception):
    """More than one rule fits the words; the message lists them."""

    def __init__(self, words: Sequence[str], candidates: Sequence[Program | Validation]) -> None:
        self.candidates = list(candidates)
        names = ", ".join(repr(label(c)) for c in candidates)
        super().__init__(f"{' '.join(words)!r} fits more than one rule: {names}")


def label(rule: Program | Validation) -> str:
    return " ".join(rule.leading_words) if isinstance(rule, Program) else rule.name


def _names_program(rule: Program, word: str) -> bool:
    """Does *word*, a command's first word, name *rule*'s program? As spelled, as PATH resolves it,
    or by its last component (a policy spells an absolute path, a shell the name)."""
    if rule.name == word:
        return True
    resolved = shutil.which(word)
    return (resolved is not None and rule.name == resolved) or pathlib.PurePath(rule.name).name == pathlib.PurePath(word).name


def find_rule(policy: Policy, words: Sequence[str]) -> Program | Validation | None:
    """The rule *words* select: a validation by its name, a program by its leading words exactly,
    by a prefix of them (the words abbreviate the rule), or as a command line the rule's leading
    words begin (the longest such rule, as an exec selects it). Raises ``AmbiguousRule``."""
    words = tuple(words)
    if not words:
        return None
    for v in policy.validations:
        if v.name == " ".join(words):
            return v
    named = [p for p in policy.programs if _names_program(p, words[0])]
    rest = words[1:]
    exact = [p for p in named if p.leading_words[1:] == rest]
    if exact:
        return exact[0]
    abbreviated = [p for p in named if p.leading_words[1:len(words)] == rest and len(p.leading_words) > len(words)]
    if len(abbreviated) == 1:
        return abbreviated[0]
    if abbreviated:
        raise AmbiguousRule(words, abbreviated)
    commands = [p for p in named if rest[:len(p.leading_words) - 1] == p.leading_words[1:]]
    if commands:
        return max(commands, key=lambda p: len(p.leading_words))
    return None


def synthetic_rule(command: Sequence[str]) -> Program:
    """A rule for a program the policy does not know yet: its name alone, under the policy view,
    so the proposal is the whole table a new rule would carry."""
    from certorail.policy import program

    return program(command[0], cwd=".", view=View.POLICY)


def grain_for(world: World, root: pathlib.Path, toolchain: Sequence[pathlib.Path], home: pathlib.Path, facts: Facts) -> Grain:
    """The ceilings on this machine: the stability model's fixed names, home's dot directories,
    and every ancestor of the root, the toolchain and home."""
    ceilings: set[pathlib.Path] = {home}
    for p in (root, home, *toolchain):
        ceilings.update(p.parents)
    for name in facts.children(home):
        if name.startswith(".") and facts.kind(home / name) is Kind.DIRECTORY:
            ceilings.add(home / name)
    return Grain(facts, expand(world.stable, root, facts), frozenset(ceilings))


def interpreters(executable: pathlib.Path, facts: Facts, limit: int = 4) -> list[pathlib.Path]:
    """The ``#!`` interpreters a script's exec reaches: the kernel opens them with no syscall of
    the program's, so a trace never shows them."""
    out: list[pathlib.Path] = []
    current = executable
    for _ in range(limit):
        if facts.kind(current) is not Kind.FILE:
            break
        try:
            with open(current, "rb") as f:
                head = f.read(512)
        except OSError:
            break
        if not head.startswith(b"#!"):
            break
        line = head[2:].split(b"\n", 1)[0].strip().split()
        if not line:
            break
        current = pathlib.Path(line[0].decode(errors="surrogateescape"))
        out.append(current)
    return out


def _free(trace: Trace, path: pathlib.Path) -> bool:
    """What every policy jail has without a grant. Not the working directory: the jail makes it
    as an empty mountpoint, and what is in it is the policy's section's to grant."""
    meta = trace.meta
    places = [pathlib.Path("/proc")]
    if meta.tmpdir is not None:
        places.append(meta.tmpdir)
    if any(within(path, p) for p in places):
        return True
    if path == meta.executable:
        return True
    return str(path) in _MINIMAL_DEV or any(within(path, d) for d in _MINIMAL_DEV_DIRS)


def suggest(traces: Sequence[Trace], policy: Policy, rule: Program | Validation, root: pathlib.Path,
            world: World, toolchain: Sequence[pathlib.Path], home: pathlib.Path, facts: Facts) -> Suggestion:
    """The ``exec`` table *rule* needs for what *traces* did: the whole table, so what the rule's
    own mounts and devices say today is not subtracted -- only what the jail has regardless of
    them, the policy's section, the toolchain and the rule's lifts."""
    bare = replace(rule, view=View.POLICY, mount_read=(), mount_write=(), devices=())
    grants = tool(policy, bare, root, toolchain, world.floor, world.stable)
    assert isinstance(grants, PolicyGrants)

    # one pass over the events, counting; the facts and the grants are asked per path, once: a
    # build's trace stats the same files thousands of times
    touched: dict[pathlib.Path, set[Op]] = {}
    executed: set[pathlib.Path] = set()
    write_count = tmp_writes = connections = forks = 0
    for trace in traces:
        tmpdir = trace.meta.tmpdir
        for e in trace.events:
            if not e.ok:
                continue
            if e.op is Op.CONNECT:
                connections += 1
                continue
            if e.op is Op.FORK:
                forks += 1
                continue
            if e.path is None:
                continue
            touched.setdefault(e.path, set()).add(e.op)
            if e.syscall in ("execve", "execveat"):
                executed.add(e.path)
            if e.op in (Op.WRITE, Op.CREATE) and not (tmpdir is not None and within(e.path, tmpdir)):
                write_count += 1
                if tmpdir is None and within(e.path, pathlib.Path("/tmp")):
                    tmp_writes += 1
    for script in sorted(executed):
        for interp in interpreters(script, facts):
            touched.setdefault(interp, set()).add(Op.READ)

    reads: set[pathlib.Path] = set()
    writes: set[pathlib.Path] = set()
    listed: set[pathlib.Path] = set()
    created: set[pathlib.Path] = set()
    granted: set[pathlib.Path] = set()
    devices: set[pathlib.Path] = set()
    device_links: dict[pathlib.Path, pathlib.Path] = {}
    dev = pathlib.Path("/dev")
    free_in = traces[0] if traces else None
    for path, ops in touched.items():
        writing = bool(ops & {Op.WRITE, Op.CREATE})
        if facts.kind(path) is Kind.DEVICE:
            if free_in is None or not _free(free_in, path):
                devices.add(path)
            continue
        if within(path, dev) and facts.kind(facts.resolve(path)) is Kind.DEVICE:
            # a link to a node (/dev/char/195:0): the driver finding its nodes by number
            if free_in is None or not _free(free_in, facts.resolve(path)):
                device_links[path] = facts.resolve(path)
            continue
        if any(_free(t, path) for t in traces):
            continue
        have = state_at(grants, path)
        if writing:
            if have is not State.WRITABLE:
                writes.add(path)
                if Op.CREATE in ops:
                    created.add(path)
            else:
                granted.add(path)
        elif have not in (State.READ_ONLY, State.WRITABLE):
            reads.add(path)
            if Op.LIST in ops:
                listed.add(path)
        else:
            granted.add(path)
    # a directory only stat'ed on the way to something the jail has or will have: the mountpoint
    # chain is there already, so its own entry needs no grant (its listing would)
    on_the_way: set[pathlib.Path] = set()
    for b in granted | reads | writes:
        on_the_way.update(b.parents)
    reads = {r for r in reads if r in listed or r not in on_the_way or facts.kind(r) is not Kind.DIRECTORY}
    grain = grain_for(world, root, toolchain, home, facts)
    mount_write = fold(writes, grain, listed=frozenset(listed), created=frozenset(created), writing=True)
    folded_writes = [p.path for p in mount_write if isinstance(p, Subtree)]
    mount_read = [
        p for p in fold(reads, grain, listed=frozenset(listed))
        if not any(within(p.path, w) for w in folded_writes)
    ]
    return Suggestion(
        label(rule), len(traces), mount_read, mount_write, sorted(devices), sorted(device_links.items()),
        write_count, tmp_writes, connections, forks, sum(t.unread for t in traces), facts,
    )


def _line(p: Proposal, facts: Facts, exact: bool) -> str:
    spelled = f"{p.path}/**" if isinstance(p, Subtree) and not exact else str(p.path)
    note = p.evidence.reason
    if isinstance(p, Subtree) and not exact:
        note = f"{note}; {p.evidence.paths} paths"
    if facts.resolve(p.path) != p.path:
        note += f"; through a link, leads to {facts.resolve(p.path)}"
    return f"  {json.dumps(spelled)},".ljust(70) + f"  # {note}"


def render(s: Suggestion, *, exact: bool = False) -> str:
    """The proposal as the lines of a rule's table, each with its evidence."""
    out = [f"# proposed by `certorail trace suggest` for {s.rule}, from {s.traces} trace{'s' if s.traces != 1 else ''}"]
    if s.unread:
        out.append(f"# {s.unread} trace lines could not be read")
    out.append('exec.view = "policy"')
    for key, lines in (("exec.mount-read", s.mount_read), ("exec.mount-write", s.mount_write)):
        if not lines:
            out.append(f"{key} = []")
            continue
        out.append(f"{key} = [")
        out += [_line(p, s.facts, exact) for p in lines]
        out.append("]")
    if s.devices:
        out.append("exec.devices = [" + ", ".join(json.dumps(str(d)) for d in s.devices) + "]   # device nodes opened")
    for link, node in s.device_links:
        out.append(f"# {link} read, a link to {node}: bubblewrap's /dev has no such links; whether the program "
                   "falls back to the node by name, `trace gaps` says")
    out.append(f"write-fs = {'true' if s.writes else 'false'}".ljust(24) + f"# {s.writes} writes outside the scratch directory")
    if s.tmp_writes:
        out.append(f"# {s.tmp_writes} of them under /tmp with no TMPDIR set: the policy view has no /tmp; a tool that "
                   "honours TMPDIR gets a scratch directory for free")
    out.append(f"network = {'true' if s.connections else 'false'}".ljust(24) + f"# {s.connections} connections")
    out.append(f"exec.spawn = {'true' if s.forks else 'false'}".ljust(24) + f"# {s.forks} processes created")
    return "\n".join(out)


# -- gaps -------------------------------------------------------------------------------------------

_DENIALS = frozenset({"ENOENT", "EACCES", "EROFS", "EPERM", "ENOTDIR"})


@dataclass(frozen=True)
class Gap:
    path: pathlib.Path
    needs: Op
    errors: tuple[str, ...]


def gaps(unjailed: Sequence[Trace], jailed: Sequence[Trace], facts: Facts) -> list[Gap]:
    """What a run under the policy was refused that the unjailed run had: failed path syscalls in
    *jailed* on paths the host has and *unjailed* reached, with the access each needs."""
    reached: dict[pathlib.Path, Op] = {}
    for trace in unjailed:
        for e in trace.events:
            if e.ok and e.path is not None and e.op in (Op.READ, Op.LIST, Op.WRITE, Op.CREATE):
                if e.op in (Op.WRITE, Op.CREATE) or e.path not in reached:
                    reached[e.path] = e.op
    seen: dict[pathlib.Path, set[str]] = {}
    for trace in jailed:
        for e in trace.events:
            if e.ok or e.path is None or e.error not in _DENIALS or e.path not in reached:
                continue
            if facts.kind(e.path) is Kind.MISSING:
                continue
            seen.setdefault(e.path, set()).add(e.error)
    return [Gap(p, reached[p], tuple(sorted(errs))) for p, errs in sorted(seen.items())]


def render_gaps(found: Sequence[Gap]) -> str:
    if not found:
        return "no gaps: every path the unjailed run reached, the jailed run reached too"
    out = [f"{len(found)} paths the jailed run was refused and the unjailed run had:"]
    for g in found:
        needs = "write" if g.needs in (Op.WRITE, Op.CREATE) else "read"
        out.append(f"  {g.path}  needs {needs}  ({', '.join(g.errors)})")
    return "\n".join(out)
