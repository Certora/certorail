"""From a rule-language program to the policy document, as TOML text, and its verdict: the
document is checked by the policy loader itself (``schema.parse_policy`` for the shape,
``policyfile.from_data`` for the meaning), so what compiles is a policy certorail accepts.

A ``Flags`` name becomes a ``[[flagset]]`` of that name and the holes that use it reference it;
every other ``let`` becomes a hole table on each ``GRANT`` that uses it; a ``GRANT`` with no
holes is the flat form (``name`` plus ``subcommand``), one with holes the templated form
(``argv`` plus ``holes``); ``READ``, ``WRITE`` and ``NO-WRITE`` fill ``[filesystem]``.
"""
import json
from dataclasses import dataclass

from certorail.author.lang import (
    EXEC_OPTIONS, Constraint, Each, Error, Flags, Grant, Let, Program, Vocabulary, parse,
)

__all__ = ["Compiled", "Diagnostic", "compile_text", "document", "to_toml"]


@dataclass(frozen=True)
class Diagnostic:
    line: int | None   # the rule-language line, when it is known
    message: str


@dataclass(frozen=True)
class Compiled:
    document: dict[str, object]
    toml: str
    diagnostics: list[Diagnostic]

    @property
    def ok(self) -> bool:
        return not self.diagnostics


# -- the document ------------------------------------------------------------------------------------


def _vocabulary(v: Vocabulary, lets: dict[str, Let], diagnostics: list[Diagnostic]) -> dict[str, object]:
    if v.any:
        return {"any": True}
    out: dict[str, object] = {}
    if v.bare:
        out["bare"] = list(v.bare)
    for fv in v.valued:
        if fv.hole is not None:
            let = lets.get(fv.hole)
            if let is None:
                diagnostics.append(Diagnostic(fv.line, f"flag {fv.flag}: no `let {fv.hole}` in scope"))
                continue
            if not isinstance(let.value, Constraint):
                diagnostics.append(Diagnostic(fv.line, f"flag {fv.flag}: {fv.hole} is not a single value (a flag's value is one token)"))
                continue
            out[fv.flag] = let.value.table()
        elif fv.constraint is not None:
            out[fv.flag] = fv.constraint.table()
    if v.expand_single_flags:
        out["expand-single-flags"] = True
    return out


def _hole(let: Let, lets: dict[str, Let], diagnostics: list[Diagnostic]) -> dict[str, object]:
    match let.value:
        case Constraint() as c:
            return c.table()
        case Each(of=c, min=minimum):
            table: dict[str, object] = {"kind": "each", **c.table()}
            if minimum:
                table["min"] = minimum
            return table
        case Flags(vocabulary=v):
            if v.any:
                return {"kind": "flags", "any": True}
            return {"kind": "flags", "flagset": let.name}


def document(program: Program) -> tuple[dict[str, object], list[Diagnostic]]:
    """The policy document *program* spells, and what is wrong with it before the loader sees it."""
    diagnostics: list[Diagnostic] = []
    lets: dict[str, Let] = {}
    for let in program.lets:
        if let.name in lets:
            diagnostics.append(Diagnostic(let.line, f"{let.name} is declared twice"))
        lets[let.name] = let

    doc: dict[str, object] = {"policy-version": 1}
    fs: dict[str, list[str]] = {}
    for entry in program.fs:
        fs.setdefault(entry.kind, []).extend(entry.locations)
    if fs:
        doc["filesystem"] = fs

    used_flagsets: dict[str, None] = {}
    programs: list[dict[str, object]] = []
    for g in program.grants:
        rule: dict[str, object] = {"name": g.program}
        holes: dict[str, object] = {}
        argv: list[str] = [g.program]
        words: list[str] = []
        for arg in g.args:
            if isinstance(arg, str):
                argv.append(arg)
                if not holes:
                    words.append(arg)
                continue
            (name,) = arg
            let = lets.get(name)
            if let is None:
                diagnostics.append(Diagnostic(g.line, f"GRANT {g.program}: no `let {name}` in scope"))
                continue
            if name in holes:
                diagnostics.append(Diagnostic(g.line, f"GRANT {g.program}: {name} is used twice"))
                continue
            variadic = isinstance(let.value, (Each, Flags))
            argv.append(f"${{{name}...}}" if variadic else f"${{{name}}}")
            holes[name] = _hole(let, lets, diagnostics)
            if isinstance(let.value, Flags) and not let.value.vocabulary.any:
                used_flagsets[name] = None
        rule["cwd"] = g.cwd[0] if len(g.cwd) == 1 else list(g.cwd)
        if holes:
            rule["argv"] = argv
            rule["holes"] = holes
        elif words:
            rule["subcommand"] = " ".join(words)
        exec_: dict[str, object] = {}
        for opt in g.options:
            if opt.key in EXEC_OPTIONS:
                if opt.key in exec_:
                    diagnostics.append(Diagnostic(opt.line, f"{opt.key} is given twice"))
                exec_[opt.key] = opt.value
            else:
                if opt.key in rule:
                    diagnostics.append(Diagnostic(opt.line, f"{opt.key} is given twice"))
                rule[opt.key] = opt.value
        if exec_:
            rule["exec"] = exec_
        programs.append(rule)

    flagsets: list[dict[str, object]] = []
    for name in used_flagsets:
        let = lets[name]
        assert isinstance(let.value, Flags)
        flagsets.append({"name": name, **_vocabulary(let.value.vocabulary, lets, diagnostics)})
    if flagsets:
        doc["flagset"] = flagsets
    if programs:
        doc["program"] = programs
    for name, let in lets.items():
        if not any(name == a[0] for g in program.grants for a in g.args if isinstance(a, tuple)) \
                and not any(fv.hole == name for l in lets.values() if isinstance(l.value, Flags) for fv in l.value.vocabulary.valued):
            diagnostics.append(Diagnostic(let.line, f"{name} is declared and never used"))
    return doc, diagnostics


# -- TOML -------------------------------------------------------------------------------------------------


def _string(s: str) -> str:
    """A TOML string: literal (single-quoted) where that keeps a regex readable, basic otherwise."""
    if "\\" in s and "'" not in s and "\n" not in s:
        return f"'{s}'"
    return json.dumps(s)


def _key(k: str) -> str:
    return k if k.replace("-", "").replace("_", "").isalnum() and not k.startswith("-") else json.dumps(k)


def _value(v: object) -> str:
    match v:
        case bool():
            return "true" if v else "false"
        case int():
            return str(v)
        case str():
            return _string(v)
        case list():
            return "[" + ", ".join(_value(x) for x in v) + "]"
        case dict():
            return "{ " + ", ".join(f"{_key(k)} = {_value(x)}" for k, x in v.items()) + " }"
        case _:
            raise TypeError(f"no TOML for {v!r}")


def to_toml(doc: dict[str, object], *, fragment: bool = False) -> str:
    """*doc* as TOML text. With *fragment*, without the ``policy-version`` line, for pasting into
    a policy that has one."""
    lines: list[str] = []
    if not fragment and "policy-version" in doc:
        lines.append(f"policy-version = {_value(doc['policy-version'])}")
    fs = doc.get("filesystem")
    if isinstance(fs, dict):
        lines += ["", "[filesystem]"]
        for k, v in fs.items():
            lines.append(f"{_key(k)} = {_value(v)}")
    for section in ("flagset", "program"):
        entries = doc.get(section)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            assert isinstance(entry, dict)
            lines += ["", f"[[{section}]]"]
            for k, v in entry.items():
                if k == "holes" and isinstance(v, dict):
                    for hole, table in v.items():
                        lines.append(f"holes.{hole} = {_value(table)}")
                else:
                    lines.append(f"{_key(k)} = {_value(v)}")
    return "\n".join(lines).lstrip("\n") + "\n"


# -- the whole way ------------------------------------------------------------------------------------------


def _checked(doc: dict[str, object]) -> list[Diagnostic]:
    """The policy loader's verdict on the document: its shape, then its meaning."""
    from certorail.policyfile import PolicyFileError, from_data
    from certorail.schema import SchemaError, parse_policy

    try:
        parse_policy(doc, "<rules>")
    except SchemaError as e:
        return [Diagnostic(None, p) for p in e.problems]
    try:
        from_data(doc, "<rules>")
    except PolicyFileError as e:
        return [Diagnostic(None, line) for line in str(e).splitlines() if line.strip()]
    return []


def compile_text(text: str, *, fragment: bool = False) -> Compiled:
    """*text* compiled and checked: the document, its TOML, and every diagnostic -- a parse
    error (with its line), the program's own problems, then the policy loader's."""
    try:
        program = parse(text)
    except Error as e:
        return Compiled({}, "", [Diagnostic(e.line, e.message)])
    doc, diagnostics = document(program)
    toml = to_toml(doc, fragment=fragment)
    if not diagnostics:
        diagnostics = _checked(doc)
    return Compiled(doc, toml, diagnostics)
