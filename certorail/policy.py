"""The security policy, evaluated against the analysis' findings.

The analysis turns a program into a list of *sites*: filesystem operations with the location of
the path they touch and what they do to it (read / write / list), and ``certora.exec`` calls with
their program, cwd and arguments. A policy says which of those are permitted. It is written in the
same vocabulary as the annotations -- ``markers.within("repos")``, ``markers.exactly("data/x")``
-- and evaluated with the same ordering the rely check uses (``location_le``), so "the policy
permits reads within ``data``" and "this function relies on a path within ``data``" mean the same
thing::

    POLICY = Policy.allow(
        read=[markers.within("data"), markers.within("repos")],
        write=[markers.within("repos")],
        programs=[
            program("git", cwd=markers.within("repos"), subcommand="status", requires=["org-checkout"]),
            program(
                "gh", cwd=".",
                argv=["gh", "api", hole("ENDPOINT"), splice("FLAGS")],
                holes={"ENDPOINT": Token(constraint(matches=r"/[a-z/]+")), "FLAGS": Flags(flagset(any=True))},
            ),
        ],
        validations=[
            validation(
                "org-repo",
                argv=("check-org", "certora", "--", param("url")),
                cwd=markers.within("repos"),
                params=("url",),
                establishes={"url": [pure("good-url")], "cwd": ["org-checkout"]},
            ),
        ],
    )

A ``validation()`` declares a runtime predicate the program may invoke as
``certora.check("org-repo", url=u, cwd=repo)``: the evaluator argv (literals plus the check's
named parameters), where it may run, and which atoms its success establishes on which argument.
An atom wrapped in ``pure()`` is a property of the value's text alone -- no effect can invalidate
it -- while a bare atom is about the environment and dies at any potentially-effectful call;
``writes=[]`` declares the evaluator itself mutates nothing, so its run kills no atoms (without
it, two checkers cannot stack environment atoms on one value). Both are trusted assertions, like
everything in this file. ``program(..., requires=[...])`` consumes atoms: the exec's cwd must
carry them, live, at the site.

*Regions* make "any potentially-effectful call" precise. ``region()`` names a piece
of state with one medium -- ``fs``, with a footprint saying where it lives, or ``network`` -- and
rules say what they
**write** (``writes=[...]``, within the media they reach: ``network=False``, ``write_fs=False``)
while environmental atoms say what they depend on (``reads={atom: [...]}``). An effect kills an
atom exactly when the two sets meet; undeclared means everything, so a policy that says nothing
keeps today's kill. The media are *enforced*: a grant with ``network=False`` or
``write_fs=False`` runs its child in a jail that denies the medium (``childjail``);
``writes`` stays a claim, since no jail can check regions.

Evaluation presupposes ``Report.ok``: every site already has a proven location. The policy
decides whether that location is one the host permits.
"""
import pathlib
import subprocess
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from os import PathLike
from typing import TYPE_CHECKING, Any, Literal, cast

from certorail import markers
from certorail.analysis import (
    ANY_NAME,
    Alternation,
    Component,
    DirSplat,
    Exact,
    Located,
    LocationFact,
    Matching,
    Named,
    OneOf,
    PseudoRegex,
    RegexLit,
    StaticPath,
    _literal_static,
    _safe_path_extension,
    alternation,
    concat,
    is_prefix,
    is_safe_name,
    known_text,
    location_le,
    pretty_location,
    url_of,
    ValidationFact
)
from certorail.childjail import Environment, Jail, JailUnavailable, View, environment_spec
from certorail.confinement import SystemJail
from certorail.effects import EVERYTHING, NOTHING, Effects, Medium, effects_of, whole
from certorail.ids import (
    BUILTIN_ATOMS,
    Atom,
    CheckId,
    FlagName,
    HoleName,
    ParamName,
    ProgramName,
    RegionId,
    SourceId,
    ValidationName,
    spelled,
)
from certorail.integrity import PIN_PATTERN, materialize
from certorail.locations import absolute_prefix_problem, parse_location
from certorail.templates import (
    BindError,
    Constraint,
    Each,
    Flags,
    Flagset,
    Hole,
    HoleRef,
    Many,
    Piece,
    Template,
    Token,
    Value,
    bind,
    hole_failures,
    instantiate,
    matches_leading,
)
from certorail.enforcement import (
    CheckSignature,
    CheckSite,
    Discharge,
    ExecSite,
    NetworkSite,
    SinkSite,
    Site,
    SourceTable,
    Vocabulary,
    WriteTable,
    host_matches,
)
from certorail import footprints

if TYPE_CHECKING:
    from certorail.sandbox import Spawner
from certorail.walker import Report

# ---------------------------------------------------------------------------
# the marker vocabulary -> the location domain (the runtime-object twin of annotations.py)
# ---------------------------------------------------------------------------

type Where = markers.Within | markers.Exactly | str | LocationFact


def _regex_of(fragment: markers.Fragment) -> PseudoRegex:
    match fragment:
        case str():
            return Exact(fragment)
        case markers.Matches(regex=r):
            return RegexLit(r)
        case markers.OneOf(names=names):
            return alternation(*(Exact(n) for n in names))
        case markers.Seq(pieces=pieces):
            return concat(*(_regex_of(p) for p in pieces))


def _components_of(fragment: markers.Fragment) -> tuple[Component, ...]:
    """A fragment in component position: a literal may name several components, a marker one."""
    match fragment:
        case str():
            parts = _safe_path_extension(fragment)
            if parts is None:
                raise ValueError(f"path fragment {fragment!r} must be relative, non-empty and free of '..'")
            return tuple(Named(p) for p in parts)
        case markers.OneOf(names=names):
            if not all(is_safe_name(n) for n in names):
                raise ValueError(f"one_of{tuple(names)} in a path must name single components")
            return (OneOf(frozenset(names)),)
        case _:
            return (Matching(_regex_of(fragment)),)


def _absolute_prefix(s: str) -> StaticPath:
    """A leading-"/" literal as an absolute location."""
    loc = _literal_static(s)
    if loc is None:
        raise ValueError(f"absolute path {s!r} must be free of '..'")
    return loc


def location_of(where: Where) -> LocationFact:
    """A location: a ``LocationFact`` passes through (the loader hands those in); a string is the
    policy's own spelling (``repos/**``, ``repos/*/x``, ``<re>``, ``{a,b}``, a leading "/" for
    the filesystem root), parsed exactly as ``policyfile`` parses it -- there is one location
    language, and a plain string never means a directory literally named ``**``. The marker
    forms remain for the annotation side."""
    match where:
        case StaticPath() | DirSplat():
            return where
        case str():
            return parse_location(where)
        case markers.Exactly(components=components):
            if not components:
                raise ValueError("exactly() needs at least one component")
            return StaticPath(tuple(c for f in components for c in _components_of(f)))
        case markers.Within(prefix=prefix, leaf=leaf):
            absolute = False
            if prefix in (".", ""):
                prefix_components: tuple[Component, ...] = ()
            elif isinstance(prefix, str) and prefix.startswith("/"):
                base = _absolute_prefix(prefix)
                prefix_components, absolute = base.path_components, True
            else:
                prefix_components = _components_of(prefix)
            if leaf is None:
                return DirSplat(prefix_components, None, absolute)
            leaf_components = _components_of(leaf)
            if len(leaf_components) != 1:
                raise ValueError("within(leaf=...) must be a single component")
            return DirSplat(prefix_components, leaf_components[0], absolute)


def _locations(wheres: Iterable[Where]) -> tuple[LocationFact, ...]:
    return tuple(location_of(w) for w in wheres)


def _one_or_many(where: Where | Iterable[Where]) -> tuple[LocationFact, ...]:
    """A location *slot* (``Program.cwd``, ``Validation.cwd``, a hole's ``location``): one
    spelling, or several meaning any-of -- the reading filesystem grants have always had."""
    if isinstance(where, (str, markers.Within, markers.Exactly, StaticPath, DirSplat)):
        return (location_of(where),)
    out = tuple(location_of(w) for w in where)
    if not out:
        raise ValueError("a location slot needs at least one location")
    return out


def pretty_locations(locations: Iterable[LocationFact]) -> str:
    names = [pretty_location(loc) for loc in locations]
    return names[0] if len(names) == 1 else "one of " + ", ".join(names)


# ---------------------------------------------------------------------------
# validations: policy-declared runtime predicates (certora.check)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Param:
    """A reference, inside an ``argv`` template, to one of the check's declared parameters."""

    name: ParamName


def param(name: str) -> Param:
    return Param(ParamName(name))


@dataclass(frozen=True)
class Pure:
    """An atom that is a property of the value's text alone: no effect can invalidate it, so it
    survives every call and dies only with the value. A bare-string atom is environmental."""

    name: Atom


def pure(name: str) -> Pure:
    return Pure(spelled(name))


CWD: ParamName = ParamName("cwd")  # the establishes-key for the check's cwd argument


def _permitted(network: bool, write_fs: bool) -> frozenset[Medium]:
    out: set[Medium] = set()
    if write_fs:
        out.add("fs")
    if network:
        out.add("network")
    return frozenset(out)


def _write_set(network: bool, write_fs: bool, writes: Effects | None) -> Effects:
    """What a grant writes: its declaration, else every region of the media it reaches."""
    return whole(_permitted(network, write_fs)) if writes is None else writes


def _env(env: Iterable[str | Mapping[str, str]] | None) -> Environment | None:
    return None if env is None else environment_spec(env)


@dataclass(frozen=True)
class AtomDef:
    """A *defined* atom: its meaning is a text property (a marker Fragment), so the checker
    establishes it directly on any value whose text it knows -- a literal ``"master"`` satisfies
    ``atom("not-force", markers.matches(r"[^-].*"))`` with no runtime check -- and it is pure by
    construction. An undefined (opaque) atom is only ever established by an evaluator."""

    name: CheckId
    regex: PseudoRegex


def atom(name: str, meaning: markers.Fragment) -> AtomDef:
    if not name:
        raise ValueError("atom: the name must be non-empty")
    if name in BUILTIN_ATOMS:
        raise ValueError(f"atom {name!r} is built in and cannot be declared")
    return AtomDef(CheckId(name), _regex_of(meaning))


@dataclass(frozen=True)
class Validation:
    """One ``validation()`` declaration: the evaluator, where it may run, and what its success
    establishes. The name, parameters, establishes-map, purity and effect-freedom are also the
    analysis-side vocabulary (``Policy.vocabulary``); the argv template is the runtime's business
    (``markers.check``)."""

    name: ValidationName
    params: tuple[ParamName, ...]
    argv: tuple[str | Param, ...]
    # where the check may run: any of these. None: the check does not care where it runs --
    # callers may omit cwd=, and no location is required or proven. Such a check cannot
    # establish atoms on cwd.
    cwd: tuple[LocationFact, ...] | None
    establishes: dict[ParamName, frozenset[Atom]]  # param name or CWD -> atoms
    pure_atoms: frozenset[Atom] = frozenset()  # the established atoms wrapped in pure()
    # the evaluator's media: may it reach the network, may it write the filesystem.
    # Enforced: the broker jails the evaluator out of a medium it does not reach (childjail)
    network: bool = True
    write_fs: bool = True
    # the regions the evaluator writes, within its media; None: undeclared, every region of them
    writes: Effects | None = None
    # the rest of the jail (``exec``): the environment (None: the broker's), process creation,
    # the filesystem view
    env: Environment | None = None
    spawn: bool = True
    view: View = View.HOST
    # under the policy view: what the evaluator sees beyond the policy's filesystem section
    # (``exec.mount-read`` / ``exec.mount-write``) and the device nodes it opens as devices
    # (``exec.devices``); the analysis never consults them
    mount_read: tuple[LocationFact, ...] = ()
    mount_write: tuple[LocationFact, ...] = ()
    devices: tuple[LocationFact, ...] = ()
    # the sha256 the declaring document pinned its evaluator to; verified against
    # the bytes captured at load. None: unpinned
    pin: str | None = None
    # the evaluator's bytes, captured when ${checkers}/x was resolved: what runs is a snapshot
    # of these, so the installed file drifting mid-run changes nothing. None: a plain evaluator
    # (a system binary), executed by path as spelled
    evaluator: bytes | None = None
    # the machine's redlines this evaluator is let past (``exec.lift-read`` / ``lift-write``):
    # a root policy's statement, never a ruleset's; the analysis never consults them
    lift_read: tuple[LocationFact, ...] = ()
    lift_write: tuple[LocationFact, ...] = ()

    @property
    def write_set(self) -> Effects:
        return _write_set(self.network, self.write_fs, self.writes)

    @property
    def effect_free(self) -> bool:
        """The evaluator's run writes no region, so it kills no atoms."""
        return self.write_set.empty

    @property
    def jail(self) -> Jail:
        """How the broker spawns the evaluator: its media, enforced, and its ``exec`` table."""
        return Jail(self.env, self.network, self.write_fs, self.spawn, self.view)


def validation(
    name: str,
    *,
    argv: Iterable[str | Param],
    cwd: Where | Iterable[Where] | None = None,
    params: Iterable[str] = (),
    establishes: Mapping[str, Iterable[str | Pure]],
    network: bool = True,
    write_fs: bool = True,
    writes: Iterable[str] | None = None,
    env: Iterable[str | Mapping[str, str]] | None = None,
    spawn: bool = True,
    view: View = View.HOST,
    mount_read: Iterable[Where] = (),
    mount_write: Iterable[Where] = (),
    devices: Iterable[Where] = (),
    pin: str | None = None,
    evaluator: bytes | None = None,
    lift_read: Iterable[Where] = (),
    lift_write: Iterable[Where] = (),
) -> Validation:
    params_t = tuple(ParamName(p) for p in params)
    if len(set(params_t)) != len(params_t) or CWD in params_t:
        raise ValueError(f"validation {name!r}: parameters must be unique and may not be named {CWD!r}")
    argv_t = tuple(argv)
    if not argv_t or not isinstance(argv_t[0], str):
        raise ValueError(f"validation {name!r}: argv must start with a literal program name")
    for piece in argv_t:
        if isinstance(piece, Param) and piece.name not in params_t:
            raise ValueError(f"validation {name!r}: argv references undeclared parameter {piece.name!r}")
    if pin is not None and PIN_PATTERN.fullmatch(pin) is None:
        raise ValueError(f'validation {name!r}: pin is "sha256:" plus 64 lowercase hex digits')
    est: dict[ParamName, frozenset[Atom]] = {}
    pure_set: set[Atom] = set()
    env_set: set[Atom] = set()
    for key, atoms in establishes.items():
        slot = ParamName(key)
        if slot != CWD and slot not in params_t:
            raise ValueError(f"validation {name!r}: establishes references undeclared parameter {key!r}")
        names: set[Atom] = set()
        for a in atoms:
            match a:
                case Pure(name=atom_id) if atom_id:
                    pure_set.add(atom_id)
                    names.add(atom_id)
                case str() as text if text in BUILTIN_ATOMS:
                    # a checker vouching for a structural property it inspected: pure, unwrapped
                    pure_set.add(BUILTIN_ATOMS[text])
                    names.add(BUILTIN_ATOMS[text])
                case str() as text if text:
                    env_set.add(CheckId(text))
                    names.add(CheckId(text))
                case _:
                    raise ValueError(f"validation {name!r}: atoms must be non-empty strings or pure(...)")
        if not names:
            raise ValueError(f"validation {name!r}: establishes entries need at least one atom")
        est[slot] = frozenset(names)
    if pure_set & env_set:
        raise ValueError(
            f"validation {name!r}: atoms declared both pure and environmental: {sorted(pure_set & env_set)}"
        )
    if cwd is None and CWD in est:
        raise ValueError(
            f"validation {name!r}: a check that does not care about its cwd cannot establish "
            "atoms on cwd"
        )
    mounts = _mounts(name, view, write_fs, mount_read, mount_write, devices)
    lifts = _lifts(name, write_fs, lift_read, lift_write)
    return Validation(
        ValidationName(name), params_t, argv_t, None if cwd is None else _one_or_many(cwd), est,
        frozenset(pure_set), network, write_fs, None if writes is None else effects_of(writes),
        _env(env), spawn, view, *mounts, pin, evaluator, *lifts,
    )


def _lifts(
    name: str, write_fs: bool, lift_read: Iterable[Where], lift_write: Iterable[Where],
) -> tuple[tuple[LocationFact, ...], tuple[LocationFact, ...]]:
    """A grant's lifts of the machine's redlines, checked: a writable lift needs the filesystem
    medium. Whether each lies within a redline this machine lets be lifted is the machine's
    question (``world.floor_findings``)."""
    reads, writes = _locations(lift_read), _locations(lift_write)
    if writes and not write_fs:
        raise ValueError(f"{name!r}: lift-write with write-fs = false: nothing it lifts could be written")
    return reads, writes


def reexec[R: Program | Validation](
    rule: R, *, env: Iterable[str | Mapping[str, str]] | None, spawn: bool, view: View,
    mount_read: Iterable[Where], mount_write: Iterable[Where], devices: Iterable[Where],
    lift_read: Iterable[Where], lift_write: Iterable[Where],
) -> R:
    """*rule* with its ``exec`` table replaced whole (an ``[[edit]]``): checked as
    the constructors check a table written in place, and nothing else about the rule changed."""
    reads, writes, nodes = _mounts(rule.name, view, rule.write_fs, mount_read, mount_write, devices)
    lifted_reads, lifted_writes = _lifts(rule.name, rule.write_fs, lift_read, lift_write)
    return replace(
        rule, env=_env(env), spawn=spawn, view=view, mount_read=reads, mount_write=writes, devices=nodes,
        lift_read=lifted_reads, lift_write=lifted_writes,
    )


def _mounts(
    name: str, view: View, write_fs: bool, mount_read: Iterable[Where], mount_write: Iterable[Where],
    devices: Iterable[Where] = (),
) -> tuple[tuple[LocationFact, ...], tuple[LocationFact, ...], tuple[LocationFact, ...]]:
    """A grant's view additions, checked: they widen the policy view, so they need it, and a
    writable addition needs the filesystem medium (the schema says the same for documents; the
    constructors are the object model and hold the rule themselves). A device is read-write or
    nothing and is not the filesystem, so ``devices`` needs no medium."""
    reads, writes, nodes = _locations(mount_read), _locations(mount_write), _locations(devices)
    if (reads or writes or nodes) and view is not View.POLICY:
        raise ValueError(f"{name!r}: mount-read / mount-write / devices widen the policy view: they need view = policy")
    if writes and not write_fs:
        raise ValueError(f"{name!r}: mount-write with write-fs = false: nothing it mounts could be written")
    return reads, writes, nodes


# ---------------------------------------------------------------------------
# the policy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Program:
    """A permitted ``certora.exec`` program."""

    name: ProgramName
    cwd: tuple[LocationFact, ...]  # the exec's cwd must lie within one of these
    # validation atoms the cwd must carry, live, at the exec (established by certora.check)
    requires: frozenset[Atom] = frozenset()
    # the leading literal arguments this rule governs ("push origin"). Once any rule for a
    # program names a subcommand, that program fails closed: an exec matching no declared
    # subcommand -- unlisted, or computed -- is denied. Prefix-freedom (checked in allow())
    # makes the applicable rule unique.
    subcommand: tuple[str, ...] = ()
    # the command-line shape. None for the flat rule: exactly the words
    # [name, *subcommand] and nothing after them -- a template with no holes. Any argument
    # beyond the words needs a template that says what it is.
    template: Template | None = None
    # provenance for reports: the ruleset (and bindings) this rule came from, None for a rule
    # the root policy wrote itself
    origin: str | None = None
    # the source atom this rule's results yield: a value extracted from the
    # exec's output is something this program produced, unmodified
    source: SourceId | None = None
    # the tool's media: they bound its write set without naming a region, and the
    # broker enforces them -- the tool runs jailed out of a medium it does not reach (childjail)
    network: bool = True
    write_fs: bool = True
    # the regions the tool writes, within its media; None: undeclared, every region of them
    writes: Effects | None = None
    # the rest of the jail (``exec``): the environment (None: the broker's), process creation,
    # the filesystem view
    env: Environment | None = None
    spawn: bool = True
    view: View = View.HOST
    # under the policy view: what the tool sees beyond the policy's filesystem section
    # (``exec.mount-read`` / ``exec.mount-write``) and the device nodes it opens as devices
    # (``exec.devices``); the analysis never consults them
    mount_read: tuple[LocationFact, ...] = ()
    mount_write: tuple[LocationFact, ...] = ()
    devices: tuple[LocationFact, ...] = ()
    # the machine's redlines this tool is let past (``exec.lift-read`` / ``lift-write``):
    # a root policy's statement, never a ruleset's; the analysis never consults them
    lift_read: tuple[LocationFact, ...] = ()
    lift_write: tuple[LocationFact, ...] = ()

    @property
    def write_set(self) -> Effects:
        return _write_set(self.network, self.write_fs, self.writes)

    @property
    def effect_free(self) -> bool:
        """The tool writes no region: it changes nothing an atom could depend on."""
        return self.write_set.empty

    @property
    def jail(self) -> Jail:
        """How the broker spawns the tool: its media, enforced, and its ``exec`` table."""
        return Jail(self.env, self.network, self.write_fs, self.spawn, self.view)

    @property
    def leading_words(self) -> tuple[str, ...]:
        """What selects this rule: the program and the literal words that follow it. A
        program's rules are prefix-free in these, so an exec selects exactly one."""
        if self.template is not None:
            return self.template.leading_words
        return (self.name, *self.subcommand)


def _demanded(c: Constraint, atoms: frozenset[Atom]) -> Constraint:
    """*c* with *atoms* also required. A requirement stays a requirement: folded into ``any``
    (a root's binding, say) it leaves an atoms-only constraint."""
    if c.any:
        return Constraint(atoms=atoms)
    return replace(c, atoms=c.atoms | atoms)


def program(
    name: str,
    *,
    cwd: Where | Iterable[Where],
    subcommand: str | Iterable[str] = (),
    requires: Iterable[str] | Mapping[str, Iterable[str]] = (),
    argv: Iterable[Piece] | None = None,
    holes: Mapping[str, Hole] | None = None,
    origin: str | None = None,
    source: str | None = None,
    network: bool = True,
    write_fs: bool = True,
    writes: Iterable[str] | None = None,
    env: Iterable[str | Mapping[str, str]] | None = None,
    spawn: bool = True,
    view: View = View.HOST,
    mount_read: Iterable[Where] = (),
    mount_write: Iterable[Where] = (),
    devices: Iterable[Where] = (),
    lift_read: Iterable[Where] = (),
    lift_write: Iterable[Where] = (),
) -> Program:
    """*requires* is the atoms the cwd must carry, or a table ``{cwd: [...], HOLE: [...]}``
    that also demands atoms of a hole's value, folded into that hole's constraint."""
    words = tuple(subcommand.split()) if isinstance(subcommand, str) else tuple(subcommand)
    if not all(isinstance(w, str) and w for w in words):
        raise ValueError(f"program {name!r}: subcommand words must be non-empty strings")
    if isinstance(requires, Mapping):
        cwd_atoms = frozenset(spelled(a) for a in requires.get(CWD, ()))
        hole_atoms = {HoleName(k): frozenset(spelled(a) for a in v) for k, v in requires.items() if k != CWD}
    else:
        cwd_atoms = frozenset(spelled(a) for a in requires)
        hole_atoms = {}
    template = None
    if argv is not None or holes is not None:
        if argv is None or holes is None:
            raise ValueError(f"program {name!r}: argv and holes go together")
        if words:
            raise ValueError(
                f"program {name!r}: a templated rule carries no subcommand; its leading words are "
                "the argv's literal head"
            )
        shaped: dict[HoleName, Hole] = {HoleName(k): h for k, h in holes.items()}
        for hname, atoms in hole_atoms.items():
            h = shaped.get(hname)
            match h:
                case Token(constraint=c):
                    shaped[hname] = Token(_demanded(c, atoms))
                case Each(constraint=c, min=minimum):
                    shaped[hname] = Each(_demanded(c, atoms), minimum)
                case _:
                    raise ValueError(
                        f"program {name!r}: requires names {hname!r}, which is not a token or "
                        "each hole of the template"
                    )
        template = Template(tuple(argv), shaped)
        if template.program != name:
            raise ValueError(f"program {name!r}: its template begins with {template.program!r}")
    elif hole_atoms:
        raise ValueError(f"program {name!r}: requires names holes, but the rule has no template")
    writes_e = None if writes is None else effects_of(writes)
    if writes_e is not None and template is not None:
        # a claim about what the tool writes presupposes knowing what the tool is told to do:
        # nothing may reach it as text it could read as an option or a subcommand
        for hname, h in template.holes.items():
            if isinstance(h, Flags) and h.flagset.any:
                raise ValueError(
                    f"program {name!r}: hole {hname!r} admits any flag, so the rule cannot say "
                    "what it writes"
                )
            if (
                isinstance(h, (Token, Each))
                and h.constraint.any
                and not template.dash_exempt(hname)
            ):
                raise ValueError(
                    f"program {name!r}: hole {hname!r} admits anything where the tool could "
                    "read it as an option, so the rule cannot say what it writes"
                )
    return Program(
        ProgramName(name),
        _one_or_many(cwd),
        cwd_atoms,
        words,
        template,
        origin,
        None if source is None else SourceId(source),
        network,
        write_fs,
        writes_e,
        _env(env),
        spawn,
        view,
        *_mounts(name, view, write_fs, mount_read, mount_write, devices),
        *_lifts(name, write_fs, lift_read, lift_write),
    )


def hole(name: str) -> HoleRef:
    """``${name}``: one token."""
    return HoleRef(HoleName(name))


def splice(name: str) -> HoleRef:
    """``${name...}``: a splice of zero or more tokens."""
    return HoleRef(HoleName(name), variadic=True)


def constraint(
    *,
    location: Where | Iterable[Where] = (),
    matches: str | None = None,
    one_of: Iterable[str] = (),
    atoms: Iterable[str] = (),
    literal: bool = False,
    any: bool = False,
) -> Constraint:
    """A hole's rely, in the marker vocabulary (see ``templates.Constraint`` for the rules)."""
    regex: PseudoRegex | None = None
    if matches is not None:
        regex = RegexLit(matches)
    names = tuple(one_of)
    if names:
        if regex is not None:
            raise ValueError("matches and one_of exclude each other")
        regex = alternation(*(Exact(n) for n in names))
    return Constraint(
        _one_or_many(location) if location else (),
        regex,
        frozenset(spelled(a) for a in atoms),
        literal,
        any,
    )


def flagset(
    bare: Iterable[str] = (),
    valued: Mapping[str, Constraint] | None = None,
    *,
    any: bool = False,
    requires: Mapping[str, Mapping[str, Iterable[str]]] | None = None,
    holes: Iterable[str] = (),
    expand_single_flags: bool = False,
) -> Flagset:
    """*requires* maps a flag to what it demands while present: atoms of ``cwd`` or of a hole,
    by name; *holes* is a named flagset's contract, the holes those demands may reach;
    *expand_single_flags* reads ``-lr`` as ``-l -r`` (``templates.Flagset``)."""
    return Flagset(
        frozenset(FlagName(b) for b in bare),
        {FlagName(k): c for k, c in (valued or {}).items()},
        any,
        {
            FlagName(f): {t: frozenset(spelled(a) for a in atoms) for t, atoms in d.items()}
            for f, d in (requires or {}).items()
        },
        frozenset(HoleName(h) for h in holes),
        expand_single_flags,
    )


@dataclass(frozen=True)
class RequiredAtom:
    """One atom a network rule requires of the URL value, with its treatment at a redirect --
    a URL the static analysis never saw:

    - ``"recheck"``: re-established from the hop URL's text (a defined atom's regex, or a
      literal checker); only textually-establishable atoms qualify.
    - ``"stop"``: the atom cannot vouch for an unseen URL, so the rule refuses to authorize
      redirect hops (another rule without it may still cover the hop).
    - ``"waive"``: the atom speaks about the original request only (say, "no auth-key
      parameter"); hops do not re-demand it, so a pre-signed redirect target with a
      colliding parameter name is not tanked.
    - ``None``: decide at ``Policy.allow`` -- recheck when the atom is textual, stop
      otherwise.

    Whatever the mode, the static check demands the atom on the original URL at every
    ``certora.network`` site."""

    name: Atom
    on_redirect: Literal["recheck", "stop", "waive"] | None = None


def waived(atom_name: str) -> RequiredAtom:
    """The atom applies to the original request only; redirects do not re-demand it."""
    return RequiredAtom(spelled(atom_name), "waive")


def rechecked(atom_name: str) -> RequiredAtom:
    """The atom is re-established from every hop URL's text; ``Policy.allow`` rejects this
    for atoms that are not textually establishable."""
    return RequiredAtom(spelled(atom_name), "recheck")


def no_redirect(atom_name: str) -> RequiredAtom:
    """The atom refuses redirects outright, even when it could be re-checked textually."""
    return RequiredAtom(spelled(atom_name), "stop")


@dataclass(frozen=True)
class NetworkRule:
    """A permitted ``certora.network`` destination, enforced by the broker (``broker.py``) on
    every request and on every redirect hop. Deny by default: a URL matching no rule is
    refused. The exec'd-program analog is coarse by design (a ``program()`` grant folds in
    whatever network that program needs); these rules govern only the confined program's own
    requests, which all pass through the broker."""

    # exact name, or "*.suffix" (matches subdomains, not the suffix itself)
    host: str
    schemes: frozenset[str] = frozenset({"https"})
    # empty means the scheme's default port only
    ports: frozenset[int] = frozenset()
    # empty means any method; name methods to tighten ("GET": reads only)
    methods: frozenset[str] = frozenset()
    # permit destinations that are (or resolve to) loopback/private/link-local addresses
    allow_nonpublic: bool = False
    # atoms the URL value must carry at the call site -- by a live certora.check, or (for an
    # exactly-known URL) discharged from its text -- each with its redirect treatment; see
    # RequiredAtom. The static check always demands all of them on the original URL.
    requires: frozenset[RequiredAtom] = frozenset()
    # per-destination overrides of the broker's global caps (None: the broker default), so one
    # slow API can get a long leash without loosening the rest of the allowlist
    read_timeout: float | None = None
    total_timeout: float | None = None
    max_response_bytes: int | None = None
    # the source atom responses from this rule yield
    source: SourceId | None = None
    # the URL paths this rule admits, server-absolute (a leading "/"), any-of; empty: any path.
    # Checked statically on the proven URL path, and by the broker on every hop, both reading the
    # path as sent (``url_path_location``)
    paths: tuple[LocationFact, ...] = ()
    # the network regions requests under this rule write; None: undeclared -- the
    # whole network medium, or nothing when the rule admits only GET and HEAD
    writes: Effects | None = None


def network(
    host: str,
    *,
    schemes: Iterable[str] = ("https",),
    ports: Iterable[int] = (),
    methods: Iterable[str] = (),
    allow_nonpublic: bool = False,
    requires: Iterable[str | RequiredAtom] = (),
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    max_response_bytes: int | None = None,
    source: str | None = None,
    path: Where | Iterable[Where] = (),
    writes: Iterable[str] | None = None,
) -> NetworkRule:
    normalized = host.lower().rstrip(".")
    if not normalized:
        raise ValueError("network rule needs a host")
    schemes_f = frozenset(s.lower() for s in schemes)
    if not schemes_f or not schemes_f <= {"http", "https"}:
        raise ValueError(f"network rule {host!r}: schemes must be among http, https")
    path_locs = _one_or_many(path) if path else ()
    for loc in path_locs:
        if not loc.absolute:
            raise ValueError(
                f"network rule {host!r}: a URL path is server-absolute, spell it with a leading '/': "
                f"{pretty_location(loc)!r}"
            )
    return NetworkRule(
        normalized,
        schemes_f,
        frozenset(int(p) for p in ports),
        frozenset(m.upper() for m in methods),
        allow_nonpublic,
        frozenset(r if isinstance(r, RequiredAtom) else RequiredAtom(spelled(r)) for r in requires),
        None if read_timeout is None else float(read_timeout),
        None if total_timeout is None else float(total_timeout),
        None if max_response_bytes is None else int(max_response_bytes),
        None if source is None else SourceId(source),
        path_locs,
        None if writes is None else effects_of(writes),
    )


def _hosts_overlap(a: str, b: str) -> bool:
    """May one host name match both host patterns (an exact name, or ``*.suffix``)?"""
    if a.startswith("*.") and b.startswith("*."):
        sa, sb = a[2:], b[2:]
        return sa == sb or sa.endswith("." + sb) or sb.endswith("." + sa)
    if a.startswith("*."):
        return b.endswith("." + a[2:])
    if b.startswith("*."):
        return a.endswith("." + b[2:])
    return a == b


def _endpoints(rule: NetworkRule) -> frozenset[tuple[str, int]]:
    """The (scheme, port) pairs a rule admits."""
    return frozenset(
        (s, p) for s in rule.schemes for p in (rule.ports or frozenset({default_port(s)}))
    )


def networks_overlap(a: NetworkRule, b: NetworkRule) -> bool:
    """May one request match both rules? Then which rule governs it -- its atoms, its source, its
    caps -- would depend on the order of the rules, so the policy refuses the pair. Host,
    scheme and port, method, and path must all be able to coincide; no ``path`` is every path."""
    if not _hosts_overlap(a.host, b.host):
        return False
    if not (_endpoints(a) & _endpoints(b)):
        return False
    if a.methods and b.methods and not (a.methods & b.methods):
        return False
    if a.paths and b.paths:
        return any(
            footprints.intersect(footprints.items_of(p), footprints.items_of(q))
            for p in a.paths for q in b.paths
        )
    return True


def path_permitted(rule: NetworkRule, url_path: LocationFact | None) -> bool:
    """Does *rule* admit a URL whose path is *url_path* (None: not proven / not placeable)? A rule
    with no ``paths`` admits any path; one with paths needs a proven path within one of them.
    The one definition: ``Policy.evaluate`` asks it of the lifted URL, the broker of every hop."""
    if not rule.paths:
        return True
    return url_path is not None and any(location_le(url_path, p) for p in rule.paths)


@dataclass(frozen=True)
class Source:
    """A read location whose contents are a source: ``read_text()``, ``open()``
    and friends on a proven path within one of *locations* yield a handle carrying *name*.
    Grants nothing -- the read must still be permitted by the filesystem grants."""

    name: SourceId
    locations: tuple[LocationFact, ...]


def source(name: str, location: Where | Iterable[Where]) -> Source:
    if not name:
        raise ValueError("source: the atom name must be non-empty")
    return Source(SourceId(name), _one_or_many(location))


# ---------------------------------------------------------------------------
# effect regions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Region:
    """A piece of state a checker can observe and a command can change, with exactly one
    medium. ``fs``: the *footprint* says where it lives, one or more locations each meaning that
    path and every descendant -- for the reader, and for a per-program write jail if one comes;
    the kill does not consult it (a program's file write is a write of the whole medium).
    ``network``: remote state, no footprint."""

    name: RegionId
    medium: Medium
    footprint: tuple[LocationFact, ...] = ()
    about: str = ""


def region(
    name: str,
    *,
    footprint: Where | Iterable[Where] | None = None,
    network: bool = False,
    about: str = "",
) -> Region:
    if not name:
        raise ValueError("region: the name must be non-empty")
    if name in ("fs", "network"):
        raise ValueError(f"region: {name!r} names a medium and is reserved")
    if network and footprint is not None:
        raise ValueError(f"region {name!r}: one medium -- a footprint (fs) or network = true, not both")
    if not network and footprint is None:
        raise ValueError(f"region {name!r}: one medium -- give a footprint (fs) or network = true")
    if network:
        assert footprint is None
        return Region(RegionId(name), "network", (), about)
    assert footprint is not None
    return Region(RegionId(name), "fs", _one_or_many(footprint), about)


def default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def matches_endpoint(rule: NetworkRule, scheme: str, host: str, port: int, method: str) -> bool:
    """Does *rule* permit *method* against ``scheme://host:port``? The one definition of the
    rule semantics: the broker asks it per redirect hop at runtime, ``Policy.evaluate`` per
    statically-proven endpoint."""
    if not host_matches(rule.host, host):
        return False
    if scheme not in rule.schemes:
        return False
    if rule.ports:
        if port not in rule.ports:
            return False
    elif port != default_port(scheme):
        return False
    if rule.methods and method not in rule.methods:
        return False
    return True


def _netloc_endpoints(netloc: PseudoRegex) -> list[tuple[str, int | None]] | None:
    """The (host, explicit-port) pairs an exactly-known netloc denotes: an Exact, or an
    alternation of Exacts. None otherwise -- a netloc only partially known cannot be held
    against the allowlist."""
    match netloc:
        case Exact(exact_str=s):
            texts = [s]
        case Alternation(any_of=branches) if all(isinstance(b, Exact) for b in branches):
            texts = [b.exact_str for b in branches if isinstance(b, Exact)]
        case _:
            return None
    out: list[tuple[str, int | None]] = []
    for text in texts:
        try:
            # urlsplit does the netloc surgery: lowercases, strips userinfo and brackets
            parts = urllib.parse.urlsplit(f"//{text}")
            host, port = parts.hostname, parts.port
        except ValueError:
            return None
        if host is None:
            return None
        out.append((host.rstrip("."), port))
    return out


def _select(rules: Sequence[Program], arguments: Sequence[Value]) -> Program | None:
    """The rule whose leading words (after the program) begin *arguments*: unique, by the
    prefix-freedom ``Policy.allow`` enforces; None when no form matches (fail closed)."""
    return next((r for r in rules if matches_leading(r.leading_words[1:], arguments)), None)


@dataclass(frozen=True)
class Refusal:
    """Why the broker will not spawn this exec."""

    reason: str


# ---------------------------------------------------------------------------
# literal checkers: running an evaluator on statically-known text at check time
# ---------------------------------------------------------------------------


def literal_slot(v: Validation, atom_name: Atom) -> str | None:
    """The single input slot through which *v* can establish *atom_name* on a literal, if it is a
    literal checker at all: effect-free (an empty write set: safe to run at check time), the atom
    pure (the result stays valid), and exactly one input -- one declared parameter, or none plus
    cwd -- so the binding of the literal is unambiguous."""
    if not v.effect_free or atom_name not in v.pure_atoms:
        return None
    if not v.params and atom_name in v.establishes.get(CWD, frozenset()):
        return CWD
    if len(v.params) == 1 and atom_name in v.establishes.get(v.params[0], frozenset()):
        return v.params[0]
    return None


def _run_literal_checker(v: Validation, slot: str, text: str, root: pathlib.Path, spawner: "Spawner") -> bool:
    """One evaluator run with *text* bound to *slot*: argv substitution for a parameter slot,
    ``cwd=root/text`` for the cwd slot (a pure text predicate should not care where it runs, so a
    parameter-slot checker runs at the root), in the validation's jail as *spawner* holds it."""
    argv = [piece if isinstance(piece, str) else text for piece in v.argv]
    if v.evaluator is not None:
        # exec the load-time snapshot: what was (pin-)verified at load is what runs
        argv[0] = materialize(v.evaluator)
    cwd = root / text if slot == CWD else root
    if not cwd.is_dir():
        return False
    try:
        with spawner.spawn(v, argv, cwd) as spawn:
            result = subprocess.run(
                spawn.argv, cwd=cwd, env=spawn.env, pass_fds=spawn.pass_fds, shell=False,
                capture_output=True, check=False,
            )
    except (OSError, JailUnavailable):
        return False  # a checker that cannot run vouches for nothing
    return result.returncode == 0


@dataclass(frozen=True)
class Command:
    """A permitted concrete exec, as the broker spawns it: the composed argv and the rule that
    admitted it (its jail says how the child is confined)."""

    argv: list[str]
    rule: Program


@dataclass(frozen=True)
class Denial:
    site: Site
    reason: str


@dataclass(frozen=True)
class Policy:
    # read covers listing too: a directory is listed, or a path probed, by reading it
    read: tuple[LocationFact, ...] = ()
    write: tuple[LocationFact, ...] = ()
    # protected: a program write that may lie at or below one of these is denied, whatever
    # ``write`` grants (a ruleset's obligation on the root, or the root's own)
    no_write: tuple[LocationFact, ...] = ()
    # the rulesets the loader composed into this policy, by label, in application order
    # ("base.toml", "unix.toml (where=repos)"): what --describe and the run announce
    applied: tuple[str, ...] = ()
    # default-allow: a program that no rule and no deny names runs with any arguments, with the
    # user's authority (unjailed, its write set undeclared: every environmental fact dies). A
    # named program is governed by its rules exactly as without it. Decided on the leading
    # program name and nothing finer -- the one classification of an exec that is decidable
    # (`git -C x push` is a `git push`, and no shape matching would say so)
    default_allow: bool = False
    # ``[system]``: the certorail process at run time -- its view, and its mounts under the policy
    # view
    system: SystemJail = SystemJail()
    # the programs `[[deny]]` named, by leading name: named, so governed; with no rule of their
    # own, refused outright -- the first-verb blacklist under default-allow
    denied: frozenset[ProgramName] = frozenset()
    programs: tuple[Program, ...] = ()
    validations: tuple[Validation, ...] = ()
    atoms: tuple[AtomDef, ...] = ()
    network: tuple[NetworkRule, ...] = ()
    sources: tuple[Source, ...] = ()
    # effects: the state vocabulary, and what each environmental atom depends on (an atom
    # absent here depends on everything)
    regions: tuple[Region, ...] = ()
    reads: Mapping[Atom, Effects] = field(default_factory=dict)

    @classmethod
    def allow(
        cls,
        *,
        read: Iterable[Where] = (),
        write: Iterable[Where] = (),
        no_write: Iterable[Where] = (),
        programs: Iterable[Program] = (),
        validations: Iterable[Validation] = (),
        atoms: Iterable[AtomDef] = (),
        network: Iterable[NetworkRule] = (),
        sources: Iterable[Source] = (),
        regions: Iterable[Region] = (),
        reads: Mapping[str, Iterable[str]] | None = None,
        applied: Iterable[str] = (),
        default_allow: bool = False,
        denied: Iterable[str] = (),
        system: SystemJail = SystemJail(),
    ) -> "Policy":
        vals = tuple(validations)
        names = [v.name for v in vals]
        if len(set(names)) != len(names):
            raise ValueError("validation names must be unique")
        atoms_t = tuple(atoms)
        defined_names = frozenset(a.name for a in atoms_t)
        if len(defined_names) != len(atoms_t):
            raise ValueError("defined atom names must be unique")
        progs = tuple(programs)
        srcs = tuple(sources)
        net_in = tuple(network)
        # source atoms are established by extraction alone: not by a checker,
        # and never with a regex definition (a literal must not satisfy them)
        source_atoms = frozenset(
            [p.source for p in progs if p.source is not None]
            + [r.source for r in net_in if r.source is not None]
            + [s.name for s in srcs]
        )
        if source_atoms & defined_names:
            raise ValueError(
                f"source atoms cannot be defined atoms: {sorted(source_atoms & defined_names)}"
            )
        if source_atoms & BUILTIN_ATOMS.keys():
            raise ValueError(
                f"source atoms cannot be built-in atoms: {sorted(source_atoms & BUILTIN_ATOMS.keys())}"
            )
        for v in vals:
            established = frozenset(a for atoms_ in v.establishes.values() for a in atoms_)
            if established & source_atoms:
                raise ValueError(
                    f"validation {v.name!r} establishes source atom(s) "
                    f"{sorted(established & source_atoms)}; only extraction establishes those"
                )
        by_name: dict[ProgramName, list[Program]] = {}
        for p in progs:
            by_name.setdefault(p.name, []).append(p)
        for pname, rs in by_name.items():
            # one shape per prefix: a program's rules are prefix-free in their leading words (a
            # bare rule is the empty prefix), so an exec selects exactly one rule and an
            # unlisted form fails closed
            for i, a in enumerate(rs):
                for b in rs[i + 1 :]:
                    if is_prefix(a.leading_words, b.leading_words) or is_prefix(
                        b.leading_words, a.leading_words
                    ):
                        raise ValueError(
                            f"program {pname!r}: forms {' '.join(a.leading_words)!r} and "
                            f"{' '.join(b.leading_words)!r} overlap; the applicable rule must be unique"
                        )
        # the same for network rules: one request, one governing rule -- its atoms, its source,
        # its caps -- decided by the URL alone, identically by the analysis and the broker
        for i, a in enumerate(net_in):
            for b in net_in[i + 1 :]:
                if networks_overlap(a, b):
                    raise ValueError(
                        f"network rules for {a.host!r} and {b.host!r} overlap: a request could match "
                        "both; narrow the hosts, schemes, ports, methods or paths so exactly one applies"
                    )
        # an atom means one thing: pure in one declaration and environmental in another is a bug.
        # A defined atom is pure by construction, however it is established; so are the
        # built-ins (properties of the text), which a checker may establish without pure()
        builtin_names = frozenset(BUILTIN_ATOMS.values())
        pure_names = {a for v in vals for a in v.pure_atoms} | defined_names | builtin_names
        conflicted = {
            a
            for v in vals
            for established in v.establishes.values()
            for a in established
            if a not in defined_names and a not in builtin_names and (a in pure_names) != (a in v.pure_atoms)
        }
        if conflicted:
            raise ValueError(f"atoms declared both pure and environmental: {sorted(conflicted)}")
        # regions: unique names; every write claim names declared regions within the
        # media the rule claims to reach; every read claim belongs to an environmental atom some
        # validation establishes and names declared regions
        regs = tuple(regions)
        medium_of: dict[RegionId, Medium] = {r.name: r.medium for r in regs}
        if len(medium_of) != len(regs):
            raise ValueError("region names must be unique")

        def within_media(what: str, e: Effects, permitted: frozenset[Medium]) -> None:
            for r in sorted(e.regions):
                if r not in medium_of:
                    raise ValueError(f"{what}: region {r!r} is not declared")
                if medium_of[r] not in permitted:
                    raise ValueError(
                        f"{what} says it writes {r!r} ({medium_of[r]}) but does not reach that medium"
                    )
            for m in sorted(e.media):
                if m not in permitted:
                    raise ValueError(f"{what} says it writes the whole {m} medium but does not reach it")

        for p in progs:
            if p.writes is not None:
                within_media(f"program {p.name!r}", p.writes, _permitted(p.network, p.write_fs))
        for v in vals:
            if v.writes is not None:
                within_media(f"validation {v.name!r}", v.writes, _permitted(v.network, v.write_fs))
        for r in net_in:
            if r.writes is not None:
                within_media(f"network rule {r.host!r}", r.writes, frozenset({"network"}))
        environmental = {
            a for v in vals for established in v.establishes.values() for a in established
        } - pure_names - source_atoms
        reads_m: dict[Atom, Effects] = {}
        for spelt, region_names in (reads or {}).items():
            name = CheckId(spelt)
            state = effects_of(region_names)
            if state.empty:
                raise ValueError(
                    f"atom {name!r}: an atom that depends on nothing is pure; declare it pure instead"
                )
            if name in pure_names or name in source_atoms:
                raise ValueError(
                    f"atom {name!r} is pure and depends on no state; reads applies to environmental atoms"
                )
            if name not in environmental:
                raise ValueError(f"reads declared for atom {name!r}, which no validation establishes")
            for r in sorted(state.regions):
                if r not in medium_of:
                    raise ValueError(f"atom {name!r} reads region {r!r}, which is not declared")
            reads_m[name] = state
        # resolve each network requirement's redirect treatment: a textually-establishable
        # atom (defined, or with a literal checker: an effect-free single-input validation)
        # defaults to being re-checked by the broker on every hop; anything else defaults to
        # refusing hops. Only an *explicit* recheck of a non-textual atom is an error.
        recheckable = defined_names | builtin_names | {
            a
            for v in vals
            for established in v.establishes.values()
            for a in established
            if literal_slot(v, a) is not None
        }
        net_rules = []
        for r in net_in:
            resolved = set()
            for ra in r.requires:
                if ra.on_redirect is None:
                    resolved.add(
                        replace(ra, on_redirect="recheck" if ra.name in recheckable else "stop")
                    )
                elif ra.on_redirect == "recheck" and ra.name not in recheckable:
                    raise ValueError(
                        f"network rule {r.host!r}: atom {ra.name!r} is declared "
                        "recheck-on-redirect but cannot be re-checked from the URL text alone "
                        "(it is neither a defined atom nor established by an effect-free "
                        "single-parameter validation)"
                    )
                else:
                    resolved.add(ra)
            net_rules.append(replace(r, requires=frozenset(resolved)))
        read_l, write_l, no_write_l = _locations(read), _locations(write), _locations(no_write)
        # what the jails lower: the filesystem section and the rules' own mounts
        jailed = [("read", read_l), ("write", write_l), ("no-write", no_write_l)] + [
            (f"{' '.join(r.leading_words) if isinstance(r, Program) else r.name} {kind}", locs)
            for r in (*progs, *vals)
            for kind, locs in (
                ("mount-read", r.mount_read), ("mount-write", r.mount_write), ("devices", r.devices),
                ("lift-read", r.lift_read), ("lift-write", r.lift_write),
            )
        ] + [
            ("[system.exec] mount-read", system.additions.read), ("[system.exec] mount-write", system.additions.write),
            ("[system.exec] devices", system.additions.device),
            ("[system.exec] lift-read", system.lifts.read), ("[system.exec] lift-write", system.lifts.write),
        ]
        for what, locs in jailed:
            for loc in locs:
                if (problem := absolute_prefix_problem(loc)) is not None:
                    raise ValueError(f"{what} {pretty_location(loc)!r}: {problem}")
        return cls(
            read=read_l, write=write_l,
            no_write=no_write_l, programs=progs, validations=vals, atoms=atoms_t,
            network=tuple(net_rules), sources=srcs, regions=regs, reads=reads_m, applied=tuple(applied),
            default_allow=default_allow, denied=frozenset(ProgramName(d) for d in denied),
            system=system,
        )

    def governed(self, name: str) -> bool:
        """Is *name* a program the policy speaks about -- by a rule, or by a deny? The one
        classification default-allow makes: a program it does not govern is let through, a
        program it governs is held to its rules."""
        return name in self.denied or any(p.name == name for p in self.programs)

    def _ungoverned(self, name: str) -> Program:
        """The rule an ungoverned program runs under when default-allow lets it through: any
        cwd within the root, no template (any arguments), the user's authority -- unjailed, its
        writes undeclared."""
        return Program(ProgramName(name), (parse_location("**"),), origin="default-allow")

    def protected(self, loc: LocationFact) -> LocationFact | None:
        """The first ``no_write`` location a write at *loc* may touch -- a path the write may name
        lying at or below one the protection names (``footprints.overlaps``) -- or None when the
        write provably stays outside every one."""
        for guarded in self.no_write:
            if footprints.overlaps(loc, footprints.footprint_of(guarded)):
                return guarded
        return None

    @property
    def source_atoms(self) -> frozenset[SourceId]:
        """The atoms extraction establishes: pure, never re-checkable from text."""
        return frozenset(
            [p.source for p in self.programs if p.source is not None]
            + [r.source for r in self.network if r.source is not None]
            + [s.name for s in self.sources]
        )

    @property
    def medium_of(self) -> dict[RegionId, Medium]:
        return {r.name: r.medium for r in self.regions}

    def write_set(self, rule: Program | Validation | NetworkRule) -> Effects:
        """What *rule* writes: its declaration, else every region of the media it
        reaches. A network rule reaches the network only, and one admitting only GET and HEAD
        writes nothing: a GET that mutates the server is the server's bug."""
        if isinstance(rule, NetworkRule):
            if rule.writes is not None:
                return rule.writes
            if rule.methods and rule.methods <= {"GET", "HEAD"}:
                return NOTHING
            return whole(["network"])
        return rule.write_set

    def read_set(self, atom_name: Atom) -> Effects:
        """What *atom_name* depends on: its declaration, else everything."""
        return self.reads.get(atom_name, EVERYTHING)

    def kills(self, rule: Program | Validation | NetworkRule, atom_name: Atom) -> bool:
        """Does an effect under *rule* kill *atom_name*? The two sets meet."""
        return self.write_set(rule).meets(self.read_set(atom_name), self.medium_of)

    def vocabulary(self) -> Vocabulary:
        """The analysis-side half of the validations, defined atoms and sources, for ``analyze``."""
        return Vocabulary(
            signatures={
                v.name: CheckSignature(
                    v.name, v.params, dict(v.establishes), self.write_set(v),
                    needs_cwd=v.cwd is not None,
                )
                for v in self.validations
            },
            pure_atoms=frozenset(a for v in self.validations for a in v.pure_atoms)
            | frozenset(a.name for a in self.atoms)
            | self.source_atoms
            | frozenset(BUILTIN_ATOMS.values()),
            defined={a.name: a.regex for a in self.atoms},
            checkable=frozenset(
                CheckId(a)
                for v in self.validations
                for established in v.establishes.values()
                for a in established
                if a not in BUILTIN_ATOMS and literal_slot(v, a) is not None
            ),
            sources=SourceTable(
                exec=tuple(
                    (p.name, p.leading_words[1:], p.source)
                    for p in self.programs
                    if p.source is not None
                ),
                network=tuple(
                    (r.host, r.paths, r.source) for r in self.network if r.source is not None
                ),
                read=tuple((loc, s.name) for s in self.sources for loc in s.locations),
            ),
            reads=dict(self.reads),
            writes=WriteTable(
                exec=tuple((p.name, p.leading_words[1:], self.write_set(p)) for p in self.programs),
                network=tuple((r.host, r.methods, self.write_set(r)) for r in self.network),
            ),
            medium_of=self.medium_of,
            network_sources=self.network_sources,
        )

    def governing_rules(self, method: str, url: "ValidationFact | str | None") -> list[NetworkRule] | None:
        """The rule governing each request a proven URL may denote -- one per request, since
        overlapping rules are refused at load -- or None when the scheme, the netloc or a
        governing rule is not known. Found exactly as ``evaluate`` finds the rule it proves."""
        lifted = url_of(url)
        if lifted is None or lifted.scheme is None or lifted.netloc is None:
            return None
        endpoints = _netloc_endpoints(lifted.netloc)
        if endpoints is None:
            return None
        found: list[NetworkRule] = []
        for host, port in endpoints:
            resolved = port if port is not None else default_port(lifted.scheme)
            rules = [
                r for r in self.network
                if matches_endpoint(r, lifted.scheme, host, resolved, method) and path_permitted(r, lifted.path)
            ]
            if len(rules) != 1:
                return None
            found.append(rules[0])
        return found

    def network_sources(self, method: str, url: "ValidationFact | None") -> frozenset[SourceId]:
        """The source atoms a response carries: the ``source`` of the rule governing the request,
        when every request the URL may denote is governed by a rule naming that same source;
        nothing otherwise."""
        rules = self.governing_rules(method, url)
        if not rules:
            return frozenset()
        named = {r.source for r in rules}
        if len(named) != 1:
            return frozenset()
        (only,) = named
        return frozenset() if only is None else frozenset({only})

    def exec_command(
        self,
        program_name: str,
        arguments: Sequence[str],
        keywords: Mapping[str, str | Sequence[str]],
        cwd: str,
        discharge: Discharge | None = None,
    ) -> "Command | Refusal":
        """The broker's re-check of one concrete exec, and the command to spawn for it: the
        argv, and the rule it came from (whose jail says how to spawn it).

        Necessarily incomplete against the full rules -- runtime strings carry no provenance,
        so environmental atoms and source atoms are the static analysis' alone. What IS
        decidable on concrete values is decided: the program is
        permitted, its leading words select a declared form (fail closed), the cwd lies within
        the rule's locations, and for a templated form the same ``bind`` and hole checks the
        analysis ran -- flag vocabulary and arity, regexes, lexical locations, the leading-dash
        guard, textual atoms -- run again on the strings. The template, not the program,
        then composes the argv."""
        rules = [p for p in self.programs if p.name == program_name]
        cwd_loc = _literal_static(cwd)
        if cwd_loc is None:
            return Refusal(f"cwd {cwd!r} has no safe location")
        if not rules:
            if self.default_allow and not self.governed(program_name):
                if keywords:
                    return Refusal(f"{program_name!r} is not governed by a rule: it has no holes to bind by keyword")
                return Command([program_name, *arguments], self._ungoverned(program_name))
            return Refusal(f"program {program_name!r} is not permitted")
        rule = _select(rules, arguments)
        if rule is None:
            return Refusal(
                f"arguments match no declared subcommand of {program_name!r} (subcommands fail closed)"
            )
        if not any(location_le(cwd_loc, allowed) for allowed in rule.cwd):
            return Refusal(f"cwd {cwd!r} is not within {pretty_locations(rule.cwd)}")
        if rule.template is None:
            if keywords:
                return Refusal(f"the rule for {program_name!r} takes no keyword arguments")
            return Command([program_name, *arguments], rule)
        bound = bind(
            rule.template,
            list(arguments),
            {k: v if isinstance(v, str) else Many(tuple(v)) for k, v in keywords.items()},
        )
        if isinstance(bound, BindError):
            return Refusal("; ".join(bound.reasons))
        # only what a string can be shown to carry is re-asked here (built-ins, defined and
        # checkable atoms, by kind); the environmental atoms and the sources were the static
        # check's
        vocabulary = self.vocabulary()
        textual = vocabulary.decidable_from_text()
        failures = hole_failures(
            bound,
            lambda value, atoms: vocabulary.missing(value, atoms & textual, discharge),
            lambda atoms: vocabulary.missing(Located(cwd_loc, "path"), atoms & textual, discharge),
        )
        if failures:
            return Refusal("; ".join(failures))
        return Command(instantiate(bound), rule)

    def exec_refusal(self, program_name: str, arguments: Sequence[str], cwd: str) -> str | None:
        """``exec_command`` for the flat form: the refusal's reason, or None when permitted."""
        outcome = self.exec_command(program_name, arguments, {}, cwd)
        return outcome.reason if isinstance(outcome, Refusal) else None

    @property
    def confines(self) -> bool:
        """Does some process run under the policy view -- a grant's child (``exec.view =
        "policy"``) or the certorail process itself (``[system.exec] view = "policy"``)?"""
        return self.system.view is View.POLICY or any(r.view is View.POLICY for r in (*self.programs, *self.validations))

    def discharger(self, root: PathLike[str] | str, spawner: "Spawner") -> Discharge:
        """A runner for literal checkers: ``discharge(atom, text)`` is True when some effect-free
        validation establishing the pure *atom* through a single slot accepts the exact *text*,
        run right now under *root*, in its rule's jail as *spawner* holds it (the run's, with its
        views). Cached per (atom, text); handed to ``evaluate`` and to ``analyze`` so constants
        need neither a ``certora.check`` nor a regex definition."""
        rootpath = pathlib.Path(root)
        cache: dict[tuple[Atom, str], bool] = {}

        def discharge(atom: Atom, text: str) -> bool:
            key = (atom, text)
            if key not in cache:
                cache[key] = any(
                    _run_literal_checker(v, slot, text, rootpath, spawner)
                    for v in self.validations
                    if (slot := literal_slot(v, atom)) is not None
                )
            return cache[key]

        return discharge

    def evaluate(
        self, report: Report, discharge: Discharge | None = None
    ) -> list[Denial]:
        return [d for site in report.sinks for d in self._evaluate(site, discharge)]

    def _evaluate(
        self, site: Site, discharge: Discharge | None = None
    ) -> list[Denial]:
        match site:
            case SinkSite(kind=kind, fact=Located(location=loc)):
                # listing a directory, or probing a path, is reading it: the read grants cover both
                permitted = self.write if kind == "write" else self.read
                if not any(location_le(loc, allowed) for allowed in permitted):
                    why = " (listing a directory is reading it: no read grant covers this one)" if kind == "list" else ""
                    return [Denial(site, f"{kind} of {pretty_location(loc)} is not permitted{why}")]
                if kind == "write" and (hit := self.protected(loc)) is not None:
                    return [Denial(
                        site,
                        f"write of {pretty_location(loc)} may touch {pretty_location(hit)}, which is "
                        "protected (no-write): name a path that provably lies outside it",
                    )]
                return []
            case SinkSite():
                return [Denial(site, "the location of the path is not proven")]
            case ExecSite(program=name, cwd=cwd, arguments=arguments, keywords=keywords):
                rules = [p for p in self.programs if p.name == name]
                if not isinstance(cwd, Located):
                    return [Denial(site, "the cwd is not proven")]  # a sink, default-allow or not
                if not rules:
                    if self.default_allow and not self.governed(name):
                        if keywords:
                            return [Denial(site, f"{name!r} is not governed by a rule: it has no holes to bind by keyword")]
                        return []  # let it ride: the user's authority, every fact killed
                    return [Denial(site, f"program {name!r} is not permitted")]
                # forms fail closed: the leading words select exactly one rule
                # (prefix-freedom); an unlisted or computed form matches nothing
                rule = _select(rules, arguments)
                if rule is None:
                    return [
                        Denial(
                            site,
                            f"arguments match no declared subcommand of {name!r} "
                            "(subcommands fail closed)",
                        )
                    ]
                if rule.template is None:
                    if keywords:
                        return [Denial(site, f"the rule for {name!r} takes no keyword arguments")]
                    reason = self._exec_mismatch(
                        rule, cwd, arguments[len(rule.leading_words) - 1:], discharge
                    )
                else:
                    reason = self._template_mismatch(
                        rule, rule.template, cwd, arguments, keywords, discharge
                    )
                if reason is None:
                    return []
                # provenance: which ruleset's rule spoke
                if rule.origin is not None:
                    reason = f"{rule.origin}: {reason}"
                return [Denial(site, reason)]
            case NetworkSite(method=method, url=url):
                lifted = url_of(url)
                if lifted is None or lifted.scheme is None or lifted.netloc is None:
                    return [
                        Denial(
                            site,
                            "the URL is not proven: its scheme and netloc must be known "
                            "(a literal URL, or urllib.parse.urlsplit guards)",
                        )
                    ]
                endpoints = _netloc_endpoints(lifted.netloc)
                if endpoints is None:
                    return [Denial(site, "the URL's netloc is not a known, finite set of hosts")]
                for host, port in endpoints:
                    resolved = port if port is not None else default_port(lifted.scheme)
                    candidates = [
                        rule
                        for rule in self.network
                        if matches_endpoint(rule, lifted.scheme, host, resolved, method)
                    ]
                    if not candidates:
                        return [
                            Denial(
                                site,
                                f"{method} {lifted.scheme}://{host}:{resolved} matches no "
                                "network rule",
                            )
                        ]
                    within_path = [rule for rule in candidates if path_permitted(rule, lifted.path)]
                    if not within_path:
                        restricted = ", ".join(
                            pretty_locations(rule.paths) for rule in candidates if rule.paths
                        )
                        if lifted.path is None:
                            reason = (
                                "the URL's path is not proven (a literal URL, or urlsplit(u).path "
                                f"guards), and the rules for {host} permit only {restricted}"
                            )
                        else:
                            reason = (
                                f"the URL's path {pretty_location(lifted.path)} is outside the "
                                f"permitted {restricted}"
                            )
                        return [Denial(site, reason)]
                    candidates = within_path
                    # whatever their redirect treatment, every required atom is demanded of
                    # the original URL here
                    missing = min(
                        (
                            self._missing_atoms(
                                url, frozenset(ra.name for ra in rule.requires), discharge
                            )
                            for rule in candidates
                        ),
                        key=len,
                    )
                    if missing:
                        return [
                            Denial(
                                site,
                                f"the URL is not validated by: {', '.join(sorted(missing))}",
                            )
                        ]
                return []
            case CheckSite(name=name, cwd=cwd):
                declared = next((v for v in self.validations if v.name == name), None)
                if declared is None:
                    return [Denial(site, f"validation {name!r} is not declared by the policy")]
                if declared.cwd is None:
                    return []  # the check declared no interest in where it runs
                if not isinstance(cwd, Located):
                    return [Denial(site, "the cwd is not proven")]
                if not any(location_le(cwd.location, allowed) for allowed in declared.cwd):
                    return [
                        Denial(
                            site,
                            f"check {name!r} may not run at {pretty_location(cwd.location)} "
                            f"(permitted: {pretty_locations(declared.cwd)})",
                        )
                    ]
                return []

    def _missing_atoms(
        self,
        value: str | ValidationFact | None,
        required: frozenset[Atom],
        discharge: Discharge | None,
    ) -> frozenset[Atom]:
        """The required atoms *value* does not carry: ``Vocabulary.missing``."""
        return self.vocabulary().missing(value, required, discharge)

    def _cwd_mismatch(
        self, rule: Program, cwd: Located, discharge: Discharge | None
    ) -> str | None:
        if not any(location_le(cwd.location, allowed) for allowed in rule.cwd):
            return f"cwd {pretty_location(cwd.location)} is not within {pretty_locations(rule.cwd)}"
        missing = self._missing_atoms(cwd, rule.requires, discharge)
        if missing:
            return f"cwd is not validated by: {', '.join(sorted(missing))}"
        return None

    def _template_mismatch(
        self,
        rule: Program,
        template: Template,
        cwd: Located,
        arguments: Sequence[Value],
        keywords: Mapping[str, object],
        discharge: Discharge | None,
    ) -> str | None:
        """The templated form: bind the call like a signature, then every hole is a rely."""
        reason = self._cwd_mismatch(rule, cwd, discharge)
        if reason is not None:
            return reason
        bound = bind(template, arguments, cast(Mapping[str, Any], keywords))
        if isinstance(bound, BindError):
            return "; ".join(bound.reasons)
        failures = hole_failures(
            bound,
            lambda value, atoms: self._missing_atoms(value, atoms, discharge),
            lambda atoms: self._missing_atoms(cwd, atoms, discharge),
        )
        return "; ".join(failures) if failures else None

    def _exec_mismatch(
        self,
        rule: Program,
        cwd: Located,
        arguments: tuple,
        discharge: Discharge | None = None,
    ) -> str | None:
        """The flat form: exactly its words. *arguments* excludes the matched subcommand words,
        so anything left is one argument too many -- a template says what an argument is."""
        reason = self._cwd_mismatch(rule, cwd, discharge)
        if reason is not None:
            return reason
        if arguments:
            return (
                f"{' '.join(rule.leading_words)!r} takes no arguments beyond its words "
                f"({len(arguments)} given); a rule that takes arguments is a template (argv + holes)"
            )
        return None


# ---------------------------------------------------------------------------
# the default policy: what ``certorail run program.py`` applies when no policy file is given
# ---------------------------------------------------------------------------

# Everything the analysis proves to lie within the root and no programs: tight enough that any
# escape from the root is a denial, loose enough that a well-formed script needs no policy file.
# The host uses ``policyfile.default_policy()``, which is this plus the installed base ruleset;
# this constant is the same posture for tests that want no rulesets involved.
DEFAULT_POLICY = Policy.allow(
    read=[markers.within(".")],
    write=[markers.within(".")],
    programs=[],
)
