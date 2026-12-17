"""strace logs as events: which paths one run read, listed, wrote or made, where it connected, what
it spawned -- each path as the program spelled it, a relative one placed by its process's working
directory at the time.

Recorded by ``certorail trace run`` as ``strace -f -ff -ttt -yy -s 65535 -e trace=...``: one
``trace.PID`` file per process, a timestamp on every line (the files are merged by it, so a child
inherits its parent's working directory as of the fork), every descriptor decorated with its path
(``3</home/u/x>``), strings untruncated. strace's text is for people; this reads the syscalls it
classifies, best effort, and says how many lines it could not read.
"""
import enum
import json
import os
import pathlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

__all__ = ["Event", "Meta", "Op", "Trace", "parse", "read_trace", "unquote"]


class Op(enum.Enum):
    READ = "read"        # contents or metadata: opened for reading, stat'ed, exec'ed, read as a link
    LIST = "list"        # the names in a directory
    WRITE = "write"      # contents or metadata changed, removed, renamed away
    CREATE = "create"    # made by the run: opened with O_CREAT, a directory, a link, a node, a rename's target
    CONNECT = "connect"  # a network connection (AF_INET, AF_INET6)
    FORK = "fork"        # a process created


@dataclass(frozen=True)
class Event:
    pid: int
    syscall: str
    op: Op
    path: pathlib.Path | None   # None for CONNECT and FORK
    error: str | None           # the errno name of a failed call; None when it succeeded

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass(frozen=True)
class Meta:
    """What ``trace run`` noted about the run: needed to place relative paths, to know what the
    jail would give for free (the working directory, the scratch directory, the executable), and
    to find the recording again -- the policy that governed the directory and the rule the
    command matched (its leading words), when there was one."""

    argv: tuple[str, ...]
    cwd: pathlib.Path
    home: pathlib.Path
    tmpdir: pathlib.Path | None = None
    executable: pathlib.Path | None = None
    started: str = ""
    status: int | None = None
    policy: pathlib.Path | None = None
    rule: tuple[str, ...] | None = None

    def to_json(self) -> dict[str, object]:
        return {
            "argv": list(self.argv), "cwd": str(self.cwd), "home": str(self.home),
            "tmpdir": None if self.tmpdir is None else str(self.tmpdir),
            "executable": None if self.executable is None else str(self.executable),
            "started": self.started, "status": self.status,
            "policy": None if self.policy is None else str(self.policy),
            "rule": None if self.rule is None else list(self.rule),
        }

    @classmethod
    def from_json(cls, data: dict[str, object]) -> "Meta":
        def path(key: str) -> pathlib.Path | None:
            value = data.get(key)
            return None if value is None else pathlib.Path(str(value))

        def words(key: str) -> tuple[str, ...] | None:
            value = data.get(key)
            return tuple(str(w) for w in value) if isinstance(value, list) else None

        return cls(
            words("argv") or (), pathlib.Path(str(data["cwd"])), pathlib.Path(str(data["home"])),
            path("tmpdir"), path("executable"),
            str(data.get("started") or ""), None if data.get("status") is None else int(str(data["status"])),
            path("policy"), words("rule"),
        )


@dataclass
class Trace:
    meta: Meta
    events: list[Event] = field(default_factory=list)
    unread: int = 0                                       # lines the parser could not make sense of
    samples: list[str] = field(default_factory=list)      # the first few of them, for the parser's author

    def skip(self, line: str) -> None:
        self.unread += 1
        if len(self.samples) < 40:
            self.samples.append(line)


# -- the text ---------------------------------------------------------------------------------------

_STAMPED = re.compile(r"^(?P<ts>\d+\.\d+) (?P<rest>.*)$")
_CALL = re.compile(r"^(?P<name>[a-z_0-9]+)\((?P<body>.*)$", re.DOTALL)
_RESUMED = re.compile(r"^<\.\.\. (?P<name>[a-z_0-9]+) resumed>(?P<rest>.*)$", re.DOTALL)
_EQUALS = re.compile(r"\)\s+=\s")   # strace pads short calls to align the =
_RESULT = re.compile(r"^(?P<value>-?\d+|0x[0-9a-fA-F]+|\?)(?:<(?P<decoration>.*)>)?(?:\s+(?P<error>E[A-Z0-9]+)\b.*)?$", re.DOTALL)
_FD = re.compile(r"^-?\d+<(?P<decoration>.*)>$", re.DOTALL)
_FLAGS = re.compile(r"flags=(?P<flags>[A-Z0-9_|]+)")
_FAMILY = re.compile(r"sa_family=(?P<family>AF_[A-Z0-9]+)")
_SUN_PATH = re.compile(r'sun_path=(?P<path>"(?:[^"\\]|\\.)*")')
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "a": "\a", "b": "\b", '"': '"', "\\": "\\"}


def unquote(text: str) -> str | None:
    """The string a quoted strace argument spells, or None for anything else -- a truncated one
    (``"..."...``), a non-string, a string it could not decode."""
    if not text.startswith('"'):
        return None
    out: list[str] = []
    i = 1
    while i < len(text):
        c = text[i]
        if c == '"':
            return None if text[i + 1:] else "".join(out)   # text after the closing quote: truncated
        if c != "\\":
            out.append(c)
            i += 1
            continue
        i += 1
        if i >= len(text):
            return None
        e = text[i]
        if e in _ESCAPES:
            out.append(_ESCAPES[e])
            i += 1
        elif e == "x":
            out.append(chr(int(text[i + 1:i + 3], 16)))
            i += 3
        elif e in "01234567":
            digits = re.match(r"[0-7]{1,3}", text[i:])
            assert digits is not None
            out.append(chr(int(digits.group(0), 8)))
            i += len(digits.group(0))
        else:
            out.append(e)
            i += 1
    return None


_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"'                    # a string
    r'|<[^<>]*(?:<[^<>]*>[^<>]*)*>'         # a descriptor's decoration, one level of nesting (-yy's device)
    r'|[()\[\]{}]'                          # brackets
    r'|,'
    r'|[^"<>()\[\]{},]+'                    # anything else
)


def split_args(text: str) -> list[str]:
    """A call's arguments at the top level: commas inside strings, brackets, braces, parentheses
    and a descriptor's ``<decoration>`` do not split. Token by token, not character by character:
    a build's trace has millions of lines."""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    for m in _TOKEN.finditer(text):
        t = m.group(0)
        if t == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
        buf.append(t)
    if buf or out:
        out.append("".join(buf).strip())
    return out


def fd_path(arg: str) -> pathlib.Path | None:
    """The path a decorated descriptor names (``3</home/u/x>``, ``4</dev/pts/0<char 136:0>>``);
    None for ``AT_FDCWD``, a socket, a pipe, an undecorated number."""
    m = _FD.match(arg)
    if m is None:
        return None
    decoration = m.group("decoration")
    if not decoration.startswith("/"):
        return None
    return pathlib.Path(decoration.split("<", 1)[0])


# -- the syscalls -------------------------------------------------------------------------------------

_OPEN_WRITES = {"O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND"}
_READS_PATH = {        # (path argument index, with a dirfd before it?)
    "stat": (0, False), "lstat": (0, False), "statfs": (0, False), "access": (0, False), "readlink": (0, False),
    "getxattr": (0, False), "lgetxattr": (0, False), "listxattr": (0, False), "llistxattr": (0, False),
    "execve": (0, False), "chdir": (0, False), "truncate": (0, False),
    "newfstatat": (1, True), "fstatat64": (1, True), "statx": (1, True), "faccessat": (1, True),
    "faccessat2": (1, True), "readlinkat": (1, True), "execveat": (1, True), "inotify_add_watch": (1, True),
    "name_to_handle_at": (1, True),
}
_WRITES_PATH = {
    "unlink": (0, False), "rmdir": (0, False), "chmod": (0, False), "chown": (0, False), "lchown": (0, False),
    "utimes": (0, False), "utime": (0, False), "setxattr": (0, False), "lsetxattr": (0, False),
    "removexattr": (0, False), "lremovexattr": (0, False),
    "unlinkat": (1, True), "fchmodat": (1, True), "fchmodat2": (1, True), "fchownat": (1, True), "utimensat": (1, True),
}
_CREATES_PATH = {
    "mkdir": (0, False), "mknod": (0, False), "creat": (0, False),
    "mkdirat": (1, True), "mknodat": (1, True),
}
_FD_WRITES = {"fchmod", "fchown", "ftruncate", "futimens", "fsetxattr", "fremovexattr"}
_FORKS = {"clone", "clone3", "fork", "vfork"}
#: every syscall `_Reader.call` classifies: a line of any other is skipped before its arguments are split
_HANDLED = (
    {"open", "openat", "openat2", "fchdir", "rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat",
     "getdents64", "getdents", "connect"}
    | set(_READS_PATH) | set(_WRITES_PATH) | set(_CREATES_PATH) | _FD_WRITES | _FORKS
)


class _Reader:
    """One pass over the merged, time-ordered lines."""

    def __init__(self, meta: Meta) -> None:
        self.meta = meta
        self.cwd: dict[int, pathlib.Path] = {}
        self.pending: dict[int, str] = {}
        self.trace = Trace(meta)

    def _place(self, pid: int, spelled: str, dirfd: str | None) -> pathlib.Path:
        p = pathlib.PurePosixPath(spelled)
        if p.is_absolute():
            return pathlib.Path(os.path.normpath(str(p)))
        base = self.cwd.get(pid, self.meta.cwd)
        if dirfd is not None and dirfd != "AT_FDCWD":
            base = fd_path(dirfd) or base
        return pathlib.Path(os.path.normpath(str(base / p)))

    def _emit(self, pid: int, name: str, op: Op, path: pathlib.Path | None, error: str | None) -> None:
        self.trace.events.append(Event(pid, name, op, path, error))

    def _path_arg(self, pid: int, args: list[str], index: int, dirfd: bool) -> pathlib.Path | None:
        if index >= len(args):
            return None
        if dirfd and args[index] == "NULL":   # futimens(fd): utimensat(fd, NULL, ...)
            return fd_path(args[index - 1])
        spelled = unquote(args[index])
        if spelled is None:
            return None
        if spelled == "" and dirfd:   # AT_EMPTY_PATH: the descriptor itself
            return fd_path(args[index - 1])
        return self._place(pid, spelled, args[index - 1] if dirfd else None)

    def line(self, pid: int, text: str) -> None:
        if text.startswith("+++") or text.startswith("---"):
            return
        if text.endswith("<unfinished ...>"):
            self.pending[pid] = text[: -len("<unfinished ...>")]
            return
        resumed = _RESUMED.match(text)
        if resumed is not None:
            head = self.pending.pop(pid, None)
            if head is None:
                self.trace.skip(text)
                return
            text = head + resumed.group("rest")
        call = _CALL.match(text)
        if call is None:
            self.trace.skip(text)
            return
        name, body = call.group("name"), call.group("body")
        if name not in _HANDLED:
            return
        splits = list(_EQUALS.finditer(body))
        if not splits:
            self.trace.skip(text)
            return
        last = splits[-1]
        args_text, result_text = body[:last.start()], body[last.end():]
        result = _RESULT.match(result_text.strip())
        if result is None:
            self.trace.skip(text)
            return
        if result.group("value") == "?":
            return   # the process left in the call (exit_group): nothing to classify
        error = result.group("error")
        value = result.group("value")
        self.call(pid, name, split_args(args_text), value, error)

    def call(self, pid: int, name: str, args: list[str], value: str, error: str | None) -> None:
        if name in ("open", "openat", "openat2"):
            index = 0 if name == "open" else 1
            path = self._path_arg(pid, args, index, index == 1)
            flags_text = args[index + 1] if index + 1 < len(args) else ""
            if name == "openat2":
                m = _FLAGS.search(flags_text)
                flags_text = "" if m is None else m.group("flags")
            flags = set(flags_text.split("|"))
            op = Op.CREATE if "O_CREAT" in flags else Op.WRITE if flags & _OPEN_WRITES else Op.READ
            self._emit(pid, name, op, path, error)
        elif name in _READS_PATH:
            index, dirfd = _READS_PATH[name]
            path = self._path_arg(pid, args, index, dirfd)
            self._emit(pid, name, Op.READ, path, error)
            if name == "chdir" and error is None and path is not None:
                self.cwd[pid] = path
        elif name == "fchdir":
            path = fd_path(args[0]) if args else None
            self._emit(pid, name, Op.READ, path, error)
            if error is None and path is not None:
                self.cwd[pid] = path
        elif name in _WRITES_PATH:
            index, dirfd = _WRITES_PATH[name]
            self._emit(pid, name, Op.WRITE, self._path_arg(pid, args, index, dirfd), error)
        elif name in _CREATES_PATH:
            index, dirfd = _CREATES_PATH[name]
            self._emit(pid, name, Op.CREATE, self._path_arg(pid, args, index, dirfd), error)
        elif name in ("rename", "renameat", "renameat2"):
            dirfd = name != "rename"
            old = self._path_arg(pid, args, 1 if dirfd else 0, dirfd)
            new = self._path_arg(pid, args, 3 if dirfd else 1, dirfd)
            self._emit(pid, name, Op.WRITE, old, error)
            self._emit(pid, name, Op.CREATE, new, error)
        elif name in ("link", "linkat"):
            dirfd = name == "linkat"
            old = self._path_arg(pid, args, 1 if dirfd else 0, dirfd)
            new = self._path_arg(pid, args, 3 if dirfd else 1, dirfd)
            self._emit(pid, name, Op.READ, old, error)
            self._emit(pid, name, Op.CREATE, new, error)
        elif name in ("symlink", "symlinkat"):
            # the target is text the link will hold, not a path the call reaches
            dirfd = name == "symlinkat"
            self._emit(pid, name, Op.CREATE, self._path_arg(pid, args, 2 if dirfd else 1, dirfd), error)
        elif name in _FD_WRITES:
            self._emit(pid, name, Op.WRITE, fd_path(args[0]) if args else None, error)
        elif name in ("getdents64", "getdents"):
            self._emit(pid, name, Op.LIST, fd_path(args[0]) if args else None, error)
        elif name == "connect":
            address = args[1] if len(args) > 1 else ""
            family = _FAMILY.search(address)
            if family is not None and family.group("family") in ("AF_INET", "AF_INET6"):
                self._emit(pid, name, Op.CONNECT, None, error)
            elif family is not None and family.group("family") == "AF_UNIX":
                sun = _SUN_PATH.search(address)
                spelled = None if sun is None else unquote(sun.group("path"))
                if spelled:
                    self._emit(pid, name, Op.WRITE, self._place(pid, spelled, None), error)
        elif name in _FORKS:
            self._emit(pid, name, Op.FORK, None, error)
            if error is None and value.isdigit() and int(value) > 0:
                self.cwd[int(value)] = self.cwd.get(pid, self.meta.cwd)


def parse(meta: Meta, logs: Iterable[tuple[int, str]]) -> Trace:
    """The events of a run: *logs* are ``(pid, text)`` per ``trace.PID`` file; their lines are
    merged by timestamp before reading, so what a process did comes after its creation."""
    stamped: list[tuple[float, int, int, str]] = []
    reader = _Reader(meta)
    for pid, text in logs:
        for n, line in enumerate(text.splitlines()):
            m = _STAMPED.match(line)
            if m is None:
                if line.strip():
                    reader.trace.skip(line)
                continue
            stamped.append((float(m.group("ts")), pid, n, m.group("rest")))
    stamped.sort()
    for _, pid, _, rest in stamped:
        reader.line(pid, rest)
    for head in reader.pending.values():
        reader.trace.skip(head)
    return reader.trace


def read_trace(directory: pathlib.Path) -> Trace:
    """A recording ``trace run`` made: ``meta.json`` and the ``trace.PID`` files beside it."""
    meta = Meta.from_json(json.loads((directory / "meta.json").read_text(encoding="utf-8")))
    logs: list[tuple[int, str]] = []
    for file in sorted(directory.glob("trace.*")):
        suffix = file.name.rsplit(".", 1)[1]
        if suffix.isdigit():
            logs.append((int(suffix), file.read_text(encoding="utf-8", errors="surrogateescape")))
    return parse(meta, logs)
