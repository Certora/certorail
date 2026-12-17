"""The rule language: a small declarative spelling of what a policy's TOML spells, for people who
would rather say what a rule's arguments are than remember how a flagset is written.

    # a comment
    let input : Location LIKE "examples/**/<.*\\.json>"     # a located argument
    let depth : Literal IN {"1", "2", "3"}                   # one of these, named by the program
    let name  : Matches "dev-[a-z]+" literal                 # a regex, named by the program
    let rest  : Each of Location LIKE "src/**" min 1         # a list of located arguments
    let what  : Any                                          # anything
    let flags : Flags {                                      # a flag vocabulary
      bare: ["--term", "-v"]
      "--input": input                                       # a valued flag, constrained like a hole
      "--mode": Literal IN {"fast", "slow"}
      expand-single-flags
    }
    let loose : Flags any                                    # whatever the program passes

    GRANT "oracle/egg-shim/target/debug/egg-shim" "build" flags input rest IN "." {
      network: false
      write-fs: false
      spawn: false
      view: policy
      mount-read: ["/srv/fixtures/**"]
      devices: ["/dev/<nvidia.*>"]
    }

    READ "src/**", "README.md"
    WRITE "out/**"
    NO-WRITE "out/keep"

A ``GRANT`` names the program, then its argument shape in order -- a quoted word is spelled as
written (a subcommand, a ``--``), a name is a hole -- then ``IN`` and the working directory, then
optionally the jail's options in braces. ``compile`` turns a file of these into the policy document
(``[[flagset]]`` per ``Flags`` name, ``[[program]]`` per ``GRANT``, ``[filesystem]`` from the rest).
"""
import enum
import re
from dataclasses import dataclass, field

__all__ = [
    "Any", "Constraint", "Each", "Error", "Flags", "FlagValue", "Grant", "Fs", "Let", "Located", "Literal",
    "Matches", "Option", "Program", "Shape", "Token", "Vocabulary", "parse", "tokenize",
]


class Error(Exception):
    def __init__(self, message: str, line: int, column: int) -> None:
        super().__init__(f"{line}:{column}: {message}")
        self.message = message
        self.line = line
        self.column = column


# -- tokens ------------------------------------------------------------------------------------------


class Kind(enum.Enum):
    WORD = "word"        # an identifier or a keyword
    STRING = "string"
    NUMBER = "number"
    PUNCT = "punct"      # one of : { } [ ] , =
    NEWLINE = "newline"
    END = "end"


@dataclass(frozen=True)
class Token:
    kind: Kind
    text: str      # a string's decoded value, a word's spelling
    line: int
    column: int    # 1-based, of the token's first character
    end: int       # the offset just past the token, in the whole text


_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUMBER = re.compile(r"\d+")
_ESCAPES = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "'": "'"}


def tokenize(text: str) -> list[Token]:
    """Tokens with lines and columns; raises ``Error`` on a character the language has no use
    for or an unterminated string. ``"..."`` decodes escapes (``\\\\`` is one backslash), ``'...'``
    is taken as written, for regexes."""
    out: list[Token] = []
    i = 0
    line = 1
    start = 0   # offset of the line's first character
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            out.append(Token(Kind.NEWLINE, "\n", line, i - start + 1, i + 1))
            i += 1
            line += 1
            start = i
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        column = i - start + 1
        if c in ':{}[],=':
            out.append(Token(Kind.PUNCT, c, line, column, i + 1))
            i += 1
            continue
        if c in "\"'":
            quote = c
            j = i + 1
            buf: list[str] = []
            while True:
                if j >= n or text[j] == "\n":
                    raise Error("unterminated string", line, column)
                d = text[j]
                if d == quote:
                    break
                if d == "\\" and quote == '"':
                    j += 1
                    if j >= n:
                        raise Error("unterminated string", line, column)
                    buf.append(_ESCAPES.get(text[j], "\\" + text[j]))
                else:
                    buf.append(d)
                j += 1
            out.append(Token(Kind.STRING, "".join(buf), line, column, j + 1))
            i = j + 1
            continue
        m = _NUMBER.match(text, i)
        if m is not None and (m.end() == n or not (text[m.end()].isalpha() or text[m.end()] == "_")):
            out.append(Token(Kind.NUMBER, m.group(0), line, column, m.end()))
            i = m.end()
            continue
        m = _WORD.match(text, i)
        if m is not None:
            out.append(Token(Kind.WORD, m.group(0), line, column, m.end()))
            i = m.end()
            continue
        raise Error(f"unexpected character {c!r}", line, column)
    out.append(Token(Kind.END, "", line, i - start + 1, i))
    return out


# -- the tree -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Constraint:
    """What one value must be, as the policy's constraint table says it."""

    location: tuple[str, ...] = ()
    matches: str | None = None
    one_of: tuple[str, ...] = ()
    literal: bool = False
    any: bool = False
    atoms: tuple[str, ...] = ()

    def table(self) -> dict[str, object]:
        out: dict[str, object] = {}
        if self.any:
            return {"any": True}
        if self.location:
            out["location"] = self.location[0] if len(self.location) == 1 else list(self.location)
        if self.matches is not None:
            out["matches"] = self.matches
        if self.one_of:
            out["one-of"] = list(self.one_of)
        if self.literal:
            out["literal"] = True
        if self.atoms:
            out["atoms"] = list(self.atoms)
        return out


@dataclass(frozen=True)
class Located:
    locations: tuple[str, ...]


@dataclass(frozen=True)
class Literal:
    choices: tuple[str, ...]


@dataclass(frozen=True)
class Matches:
    regex: str


@dataclass(frozen=True)
class Any:
    pass


type Shape = Located | Literal | Matches | Any


@dataclass(frozen=True)
class Each:
    """``Each of SHAPE [min N]``: a variadic hole."""

    of: Constraint
    min: int = 0


@dataclass(frozen=True)
class FlagValue:
    """A valued flag's constraint: a hole by name, or its own."""

    flag: str
    hole: str | None
    constraint: Constraint | None
    line: int


@dataclass(frozen=True)
class Vocabulary:
    bare: tuple[str, ...]
    valued: tuple[FlagValue, ...]
    expand_single_flags: bool
    any: bool


@dataclass(frozen=True)
class Flags:
    vocabulary: Vocabulary


@dataclass(frozen=True)
class Let:
    name: str
    value: Constraint | Each | Flags
    line: int


@dataclass(frozen=True)
class Option:
    key: str
    value: object      # bool, str, int, or a list of str
    line: int


@dataclass(frozen=True)
class Grant:
    program: str
    args: tuple[str | tuple[str], ...]   # a quoted word as str; a hole as a 1-tuple of its name
    cwd: tuple[str, ...]
    options: tuple[Option, ...]
    line: int


@dataclass(frozen=True)
class Fs:
    kind: str   # read | write | no-write
    locations: tuple[str, ...]
    line: int


@dataclass
class Program:
    lets: list[Let] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)
    fs: list[Fs] = field(default_factory=list)


# -- the parser ------------------------------------------------------------------------------------------

STATEMENTS = ("let", "GRANT", "READ", "WRITE", "NO-WRITE")
SHAPES = ("Location", "Literal", "Matches", "Any")
EXEC_OPTIONS = ("spawn", "view", "env", "mount-read", "mount-write", "devices", "lift-read", "lift-write")
RULE_OPTIONS = ("network", "write-fs", "writes", "requires", "source")
OPTIONS = RULE_OPTIONS + EXEC_OPTIONS


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.i = 0

    # -- primitives --

    @property
    def tok(self) -> Token:
        return self.tokens[self.i]

    def error(self, message: str, tok: Token | None = None) -> Error:
        t = self.tok if tok is None else tok
        return Error(message, t.line, t.column)

    def take(self) -> Token:
        t = self.tokens[self.i]
        self.i += 1
        return t

    def skip_newlines(self) -> None:
        while self.tok.kind is Kind.NEWLINE:
            self.i += 1

    def at(self, kind: Kind, text: str | None = None) -> bool:
        return self.tok.kind is kind and (text is None or self.tok.text == text)

    def expect(self, kind: Kind, text: str | None = None, what: str | None = None) -> Token:
        if not self.at(kind, text):
            want = what or (repr(text) if text is not None else kind.value)
            found = "end of file" if self.tok.kind is Kind.END else "end of line" if self.tok.kind is Kind.NEWLINE else repr(self.tok.text)
            raise self.error(f"expected {want}, found {found}")
        return self.take()

    def end_of_statement(self) -> None:
        if self.tok.kind in (Kind.NEWLINE, Kind.END):
            return
        raise self.error(f"unexpected {self.tok.text!r} after the statement")

    def strings(self, open_: str | None, close: str | None) -> tuple[str, ...]:
        """``"a", "b"`` or, with brackets, ``[ "a", "b" ]`` across lines."""
        out: list[str] = []
        if open_ is not None and self.at(Kind.PUNCT, open_):
            self.take()
            self.skip_newlines()
            while not self.at(Kind.PUNCT, close):
                out.append(self.expect(Kind.STRING, what="a quoted string").text)
                self.skip_newlines()
                if self.at(Kind.PUNCT, ","):
                    self.take()
                    self.skip_newlines()
            self.take()
            return tuple(out)
        out.append(self.expect(Kind.STRING, what="a quoted string").text)
        while self.at(Kind.PUNCT, ","):
            self.take()
            out.append(self.expect(Kind.STRING, what="a quoted string").text)
        return tuple(out)

    # -- shapes and constraints --

    def constraint(self) -> Constraint:
        """``Location LIKE ...``, ``Literal IN {...}``, ``Matches "..."``, ``Any``, each with an
        optional ``literal`` and ``atoms [...]`` after it."""
        t = self.expect(Kind.WORD, what="a shape: Location, Literal, Matches or Any")
        c: Constraint
        match t.text:
            case "Any":
                return Constraint(any=True)
            case "Location":
                self.expect(Kind.WORD, "LIKE")
                c = Constraint(location=self.strings("[", "]"))
            case "Literal":
                self.expect(Kind.WORD, "IN")
                c = Constraint(one_of=self.strings("{", "}"), literal=True)
            case "Matches":
                c = Constraint(matches=self.expect(Kind.STRING, what="a regex in quotes").text)
            case _:
                raise self.error(f"{t.text!r} is not a shape: Location, Literal, Matches or Any", t)
        while self.at(Kind.WORD, "literal") or self.at(Kind.WORD, "atoms"):
            if self.take().text == "literal":
                c = Constraint(c.location, c.matches, c.one_of, True, c.any, c.atoms)
            else:
                c = Constraint(c.location, c.matches, c.one_of, c.literal, c.any, self.strings("[", "]"))
        return c

    def vocabulary(self) -> Vocabulary:
        if self.at(Kind.WORD, "any"):
            self.take()
            return Vocabulary((), (), False, True)
        self.expect(Kind.PUNCT, "{", "'{' or 'any' after Flags")
        bare: list[str] = []
        valued: list[FlagValue] = []
        expand = False
        self.skip_newlines()
        while not self.at(Kind.PUNCT, "}"):
            if self.at(Kind.END):
                raise self.error("the Flags block is not closed with '}'")
            if self.at(Kind.WORD, "bare"):
                self.take()
                self.expect(Kind.PUNCT, ":")
                bare += self.strings("[", "]")
            elif self.at(Kind.WORD, "expand-single-flags"):
                self.take()
                expand = True
            elif self.at(Kind.STRING):
                t = self.take()
                if not t.text.startswith("-"):
                    raise self.error(f"a flag begins with '-': {t.text!r}", t)
                self.expect(Kind.PUNCT, ":")
                if self.at(Kind.WORD) and self.tok.text not in SHAPES:
                    valued.append(FlagValue(t.text, self.take().text, None, t.line))
                else:
                    valued.append(FlagValue(t.text, None, self.constraint(), t.line))
            else:
                raise self.error("expected bare: [...], \"-flag\": SHAPE, or expand-single-flags")
            if self.at(Kind.PUNCT, ","):
                self.take()
            self.skip_newlines()
        self.take()
        return Vocabulary(tuple(bare), tuple(valued), expand, False)

    # -- statements --

    def let(self) -> Let:
        start = self.take()
        name = self.expect(Kind.WORD, what="a name")
        if not re.fullmatch(r"[A-Za-z_]\w*", name.text):
            raise self.error(f"{name.text!r} is not a name (letters, digits and _)", name)
        self.expect(Kind.PUNCT, ":")
        value: Constraint | Each | Flags
        if self.at(Kind.WORD, "Flags"):
            self.take()
            value = Flags(self.vocabulary())
        elif self.at(Kind.WORD, "Each"):
            self.take()
            self.expect(Kind.WORD, "of")
            inner = self.constraint()
            minimum = 0
            if self.at(Kind.WORD, "min"):
                self.take()
                minimum = int(self.expect(Kind.NUMBER, what="a number").text)
            value = Each(inner, minimum)
        else:
            value = self.constraint()
        self.end_of_statement()
        return Let(name.text, value, start.line)

    def option_value(self) -> object:
        if self.at(Kind.WORD):
            t = self.take()
            if t.text in ("true", "false"):
                return t.text == "true"
            if t.text in ("policy", "host"):
                return t.text
            raise self.error(f"{t.text!r} is not an option value: true, false, policy, host, a string, a number or a list", t)
        if self.at(Kind.NUMBER):
            return int(self.take().text)
        if self.at(Kind.STRING):
            return self.take().text
        if self.at(Kind.PUNCT, "["):
            return list(self.strings("[", "]"))
        raise self.error("expected an option value")

    def grant(self) -> Grant:
        start = self.take()
        program = self.expect(Kind.STRING, what="the program, in quotes").text
        args: list[str | tuple[str]] = []
        while not self.at(Kind.WORD, "IN"):
            if self.at(Kind.STRING):
                args.append(self.take().text)
            elif self.at(Kind.WORD):
                args.append((self.take().text,))
            else:
                raise self.error("expected an argument (a quoted word or a hole's name) or IN")
        self.take()
        cwd = self.strings("[", "]")
        options: list[Option] = []
        if self.at(Kind.PUNCT, "{"):
            self.take()
            self.skip_newlines()
            while not self.at(Kind.PUNCT, "}"):
                if self.at(Kind.END):
                    raise self.error("the options block is not closed with '}'")
                key = self.expect(Kind.WORD, what="an option: " + ", ".join(OPTIONS))
                if key.text not in OPTIONS:
                    raise self.error(f"{key.text!r} is not an option: " + ", ".join(OPTIONS), key)
                self.expect(Kind.PUNCT, ":")
                options.append(Option(key.text, self.option_value(), key.line))
                if self.at(Kind.PUNCT, ","):
                    self.take()
                self.skip_newlines()
            self.take()
        self.end_of_statement()
        return Grant(program, tuple(args), cwd, tuple(options), start.line)

    def fs(self) -> Fs:
        start = self.take()
        return Fs(start.text.lower(), self.strings("[", "]"), start.line)

    def program(self) -> Program:
        out = Program()
        while True:
            self.skip_newlines()
            if self.at(Kind.END):
                return out
            if self.at(Kind.WORD, "let"):
                out.lets.append(self.let())
            elif self.at(Kind.WORD, "GRANT"):
                out.grants.append(self.grant())
            elif self.tok.kind is Kind.WORD and self.tok.text in ("READ", "WRITE", "NO-WRITE"):
                out.fs.append(self.fs())
                self.end_of_statement()
            else:
                raise self.error("expected a statement: let, GRANT, READ, WRITE or NO-WRITE")


def parse(text: str) -> Program:
    """The program *text* spells; raises ``Error`` with the line and column of the first problem."""
    return _Parser(tokenize(text)).program()
