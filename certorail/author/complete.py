"""Completions for the rule language, from the text before the cursor: what may come next, and
what the names around here are -- statements, shapes, declared holes, flag spellings, the
options of a GRANT, and for anything in quotes the paths under the root (with ``**``, ``<regex>``
and ``{a,b}`` where a location is being spelled) and the executables on PATH where a program is."""
import os
import pathlib
import shutil
import stat
from dataclasses import dataclass
from functools import lru_cache

from certorail.author.lang import EXEC_OPTIONS, OPTIONS, RULE_OPTIONS, Constraint, Flags, Program, parse

__all__ = ["Completion", "Context", "complete"]


@dataclass(frozen=True)
class Completion:
    label: str
    insert: str      # replaces the text from ``start`` to the cursor
    detail: str = ""


@dataclass(frozen=True)
class Context:
    start: int                     # where the text being completed begins
    completions: list[Completion]
    in_string: bool = False        # the cursor is inside a quoted string


# -- scanning the prefix ------------------------------------------------------------------------------------


@dataclass
class _Scan:
    tokens: list[tuple[str, str]]   # (kind, text) of the current statement, kinds: word string punct number
    blocks: list[tuple[str, str]]   # open brackets with the statement keyword they belong to
    in_string: bool
    string_start: int               # offset just after the opening quote
    word_start: int                 # offset where the word under the cursor begins


def _scan(text: str) -> _Scan:
    tokens: list[tuple[str, str]] = []
    blocks: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    word_start = n
    while i < n:
        c = text[i]
        if c == "\n":
            if not blocks:
                tokens = []
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" and c == '"' else 1
            if j >= n:
                return _Scan(tokens, blocks, True, i + 1, i + 1)
            tokens.append(("string", text[i + 1:j]))
            i = j + 1
            continue
        if c in ":{}[],=":
            stmt = tokens[0][1] if tokens and tokens[0][0] == "word" else ""
            if c in "{[":
                blocks.append((c, stmt))
            elif c in "}]" and blocks:
                blocks.pop()
            tokens.append(("punct", c))
            i += 1
            continue
        j = i
        while j < n and (text[j].isalnum() or text[j] in "_-"):
            j += 1
        if j == i:
            i += 1
            continue
        kind = "number" if text[i:j].isdigit() else "word"
        tokens.append((kind, text[i:j]))
        if j == n:
            word_start = i
        i = j
    return _Scan(tokens, blocks, False, n, word_start)


# -- the names around here -------------------------------------------------------------------------------


def _declared(text: str) -> dict[str, str]:
    """Every ``let`` name the whole text declares, with what it is; a text that does not parse
    gives what parses up to the first error, by lines."""
    out: dict[str, str] = {}
    lines = text.splitlines()
    program: Program | None = None
    while lines:
        try:
            program = parse("\n".join(lines))
            break
        except Exception:
            lines.pop()
    if program is not None:
        for let in program.lets:
            match let.value:
                case Flags():
                    out[let.name] = "Flags"
                case Constraint():
                    out[let.name] = "a value"
                case _:
                    out[let.name] = "Each"
    return out


@lru_cache(maxsize=1)
def _on_path() -> tuple[str, ...]:
    names: set[str] = set()
    for d in os.environ.get("PATH", "").split(os.pathsep):
        try:
            for name in os.listdir(d):
                p = os.path.join(d, name)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o111:
                    names.add(name)
        except OSError:
            continue
    return tuple(sorted(names))


def _entries(root: pathlib.Path, spelled: str, *, executables: bool = False) -> list[Completion]:
    """The entries under *root* that continue *spelled* (a relative or absolute path prefix):
    directories with a trailing ``/``, files as they are."""
    base = pathlib.Path("/") if spelled.startswith("/") else root
    head, _, part = spelled.rpartition("/")
    directory = base / head.lstrip("/") if head else base
    out: list[Completion] = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return out
    for name in names:
        if not name.startswith(part) or (name.startswith(".") and not part.startswith(".")):
            continue
        p = directory / name
        if p.is_dir():
            out.append(Completion(name + "/", name + "/", "directory"))
        elif not executables or (p.is_file() and os.access(p, os.X_OK)):
            out.append(Completion(name, name, "file"))
    return out


def _location(root: pathlib.Path, spelled: str, start: int) -> Context:
    head, _, part = spelled.rpartition("/")
    hints = [
        Completion("**", "**", "this directory and everything below"),
        Completion("**/<regex>", "**/<", "any entry below whose name matches a regex"),
        Completion("<regex>", "<", "one name matching a regex, e.g. <.*\\.json>"),
        Completion("*", "*", "any one name"),
        Completion("{a,b}", "{", "one of the names"),
    ]
    shown = [h for h in hints if h.insert.startswith(part)] if part else hints
    return Context(start + len(head) + (1 if head or spelled.startswith("/") and not head else 0),
                   _entries(root, spelled) + shown)


# -- the contexts ----------------------------------------------------------------------------------------------


def _words(items: list[tuple[str, str, str]], prefix: str, start: int) -> Context:
    return Context(start, [Completion(label, insert, detail) for label, insert, detail in items if insert.startswith(prefix) or label.startswith(prefix)])


_SHAPES = [
    ("Location LIKE \"...\"", 'Location LIKE "', "a path or pattern under the root, proven by the program"),
    ("Literal IN {\"a\", \"b\"}", 'Literal IN {"', "one of these words, named by the program itself"),
    ("Matches \"regex\"", 'Matches "', "text the program is known to match"),
    ("Any", "Any", "anything at all"),
]
_LET_SHAPES = _SHAPES + [
    ("Each of ...", "Each of ", "a list: one constraint for every element"),
    ("Flags { ... }", "Flags {\n  bare: [", "a flag vocabulary: bare flags and valued ones"),
    ("Flags any", "Flags any", "whatever flags the program passes"),
]
_STATEMENTS = [
    ("let", "let ", "declare a hole: let NAME : SHAPE"),
    ("GRANT", 'GRANT "', 'a program rule: GRANT "prog" ARGS... IN "cwd" { options }'),
    ("READ", 'READ "', "[filesystem] read locations"),
    ("WRITE", 'WRITE "', "[filesystem] write locations"),
    ("NO-WRITE", 'NO-WRITE "', "[filesystem] protections"),
]
_OPTION_HINTS = {
    "network": "false: an empty network namespace",
    "write-fs": "false: the filesystem read-only, a private TMPDIR aside",
    "writes": "the regions the tool writes, [] for none",
    "requires": "atoms the cwd must carry",
    "source": "the pure atom the output yields",
    "spawn": "false: the tool may create no process",
    "view": "policy: only what the policy grants exists; host: everything",
    "env": "the exact environment: names passed through, NAME = \"value\" set",
    "mount-read": "under view: policy, read-only beyond the section",
    "mount-write": "under view: policy, writable beyond the section",
    "devices": "device nodes opened as devices, e.g. /dev/<nvidia.*>",
    "lift-read": "this machine's redlines let past, readable",
    "lift-write": "this machine's redlines let past, writable",
}


def complete(text: str, cursor: int, root: pathlib.Path) -> Context:
    """What may be typed at *cursor*. ``Context.start`` is where the text to replace begins."""
    found = _complete(text, cursor, root)
    return Context(found.start, found.completions, _scan(text[:cursor]).in_string)


def _complete(text: str, cursor: int, root: pathlib.Path) -> Context:
    prefix = text[:cursor]
    scan = _scan(prefix)
    toks = scan.tokens
    declared = _declared(text)
    word = prefix[scan.word_start:] if not scan.in_string else prefix[scan.string_start:]
    start = scan.string_start if scan.in_string else scan.word_start
    block = scan.blocks[-1] if scan.blocks else None
    stmt = toks[0][1] if toks and toks[0][0] == "word" else ""
    last = toks[-1] if toks else ("", "")
    before = toks[-2] if len(toks) > 1 else ("", "")

    def values() -> list[tuple[str, str, str]]:
        return [(n, n, what) for n, what in declared.items() if what == "a value"]

    # -- in a string --
    if scan.in_string:
        if stmt == "GRANT" and last == ("word", "GRANT"):
            found = [Completion(n, n, "on PATH") for n in _on_path() if n.startswith(word)] if "/" not in word else []
            return Context(start if "/" not in word else start + len(word.rpartition("/")[0]) + 1,
                           _entries(root, word, executables=True) + found[:200])
        if stmt in ("READ", "WRITE", "NO-WRITE") or last == ("word", "LIKE") or last == ("word", "IN") and stmt == "GRANT" \
                or (block is not None and block[0] == "[" and before[1] in ("mount-read", "mount-write", "lift-read", "lift-write", "devices", "LIKE")):
            return _location(root, word, start)
        if block is not None and block[0] == "[" and len(toks) >= 2 and toks[-2:] == [("word", "cwd"), ("punct", ":")]:
            return _location(root, word, start)
        return Context(start, [])

    # -- inside a Flags block --
    if block is not None and block[0] == "{" and block[1] == "let":
        if last == ("punct", ":") and before[0] == "string":
            return _words(values() + [(l, i, d) for l, i, d in _SHAPES], word, start)
        if last == ("punct", ":") and before == ("word", "bare"):
            return Context(start, [Completion('["--flag", "-x"]', '["', "the flags that take no value")])
        return _words([
            ("bare: [...]", "bare: [", "flags that take no value"),
            ('"--flag": SHAPE', '"--', "a valued flag: what its value must be"),
            ("expand-single-flags", "expand-single-flags", "read -lr as -l -r"),
        ], word, start)

    # -- inside a GRANT's options --
    if block is not None and block[0] == "{" and block[1] == "GRANT":
        if last == ("punct", ":") and before[0] == "word":
            key = before[1]
            if key in ("network", "write-fs", "spawn"):
                return _words([("false", "false", ""), ("true", "true", "")], word, start)
            if key == "view":
                return _words([("policy", "policy", _OPTION_HINTS["view"]), ("host", "host", "")], word, start)
            if key in ("writes", "requires", "env", *EXEC_OPTIONS):
                return Context(start, [Completion("[...]", '["', _OPTION_HINTS.get(key, ""))])
            return Context(start, [])
        return _words([(k, k + ": ", _OPTION_HINTS[k]) for k in (*RULE_OPTIONS, *EXEC_OPTIONS)], word, start)

    # -- inside Literal IN { } or a list: strings only --
    if block is not None:
        return Context(start, [])

    # -- a statement --
    if not toks or (len(toks) == 1 and toks[0][0] == "word" and scan.word_start < cursor):
        return _words(_STATEMENTS, word, start)
    if stmt == "let":
        if len(toks) == 1 or (len(toks) == 2 and scan.word_start < cursor):
            return Context(start, [])   # the name
        if last == ("punct", ":") or (before == ("punct", ":") and scan.word_start < cursor):
            return _words(_LET_SHAPES, word, start)
        if last == ("word", "of") or (before == ("word", "of") and scan.word_start < cursor):
            return _words(_SHAPES, word, start)
        if last == ("word", "Location"):
            return _words([("LIKE", 'LIKE "', "")], word, start)
        if last == ("word", "Literal"):
            return _words([("IN", 'IN {"', "")], word, start)
        if last == ("word", "Each"):
            return _words([("of", "of ", "")], word, start)
        if last == ("word", "Flags"):
            return _words([("{ ... }", "{\n  bare: [", "a vocabulary"), ("any", "any", "an open vocabulary")], word, start)
        tail = [("literal", "literal", "the program names the value itself"), ("atoms [...]", "atoms [", "facts the value must carry")]
        if any(t == ("word", "Each") for t in toks):
            tail.append(("min N", "min ", "at least this many"))
        return _words(tail, word, start)
    if stmt == "GRANT":
        if any(t == ("word", "IN") for t in toks):
            return _words([("{ options }", "{\n  ", "network, write-fs, spawn, view, mount-read, ...")], word, start) if last[0] == "string" else Context(start, [])
        if len(toks) >= 2:
            items = [(n, n, what) for n, what in declared.items()] + [
                ('"word"', '"', "a word spelled as written: a subcommand, --"),
                ("IN", 'IN "', "then the working directory"),
            ]
            return _words(items, word, start)
        return Context(start, [])
    if stmt in ("READ", "WRITE", "NO-WRITE"):
        return _words([('"location"', '"', "")], word, start) if last[0] != "string" else _words([(",", ', "', "another")], word, start)
    return Context(start, [])
