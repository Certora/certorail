"""Adding a compiled document to an existing policy file, as text, so what the author wrote
stays as written: ``[[flagset]]`` and ``[[program]]`` tables go at the end; ``[filesystem]``
entries join the lists already there (a ``read = [...]`` line is rewritten with the union, a
missing key is added under the header, a missing header is added at the end). The result is
checked by the policy loader before anything is written back."""
import re
import tomllib
from dataclasses import dataclass

from certorail.author.compile import to_toml

__all__ = ["Merged", "merge"]

_HEADER = re.compile(r"^\s*\[(?P<name>[^\[\]].*?)\]\s*(#.*)?$", re.MULTILINE)
_ARRAY_HEADER = re.compile(r"^\s*\[\[.*\]\]\s*(#.*)?$", re.MULTILINE)


@dataclass(frozen=True)
class Merged:
    text: str
    added: int           # tables added
    problems: list[str]  # the loader's objections, if any: then nothing should be written


def _array_end(text: str, start: int) -> int:
    """The offset just past the ``]`` closing the array that opens at *start*."""
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c in "\"'":
            j = text.index(c, i + 1)
            while c == '"' and text[j - 1] == "\\":
                j = text.index(c, j + 1)
            i = j + 1
            continue
        if c == "#":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("an array that does not close")


def _section(text: str, name: str) -> tuple[int, int] | None:
    """The span of the body of table *name*: from after its header line to the next header."""
    for m in _HEADER.finditer(text):
        if m.group("name").strip() == name:
            body_start = m.end()
            following = [h.start() for h in _HEADER.finditer(text, body_start)] + [h.start() for h in _ARRAY_HEADER.finditer(text, body_start)]
            return body_start, min(following, default=len(text))
    return None


def _render(values: list[str]) -> str:
    return "[" + ", ".join(to_toml({"policy-version": 1, "filesystem": {"x": [v]}}).split("x = [", 1)[1].rsplit("]", 1)[0] for v in values) + "]"


def _add_locations(text: str, key: str, values: list[str]) -> str:
    span = _section(text, "filesystem")
    if span is None:
        return text.rstrip("\n") + f"\n\n[filesystem]\n{key} = {_render(values)}\n"
    start, end = span
    body = text[start:end]
    m = re.search(rf"^[ \t]*{re.escape(key)}[ \t]*=[ \t]*\[", body, re.MULTILINE)
    if m is None:
        return text[:start] + f"\n{key} = {_render(values)}" + text[start:]
    open_at = start + m.end() - 1
    close_at = _array_end(text, open_at)
    existing = tomllib.loads(f"x = {text[open_at:close_at]}")["x"]
    union = [str(v) for v in existing] + [v for v in values if v not in existing]
    return text[:open_at] + _render(union) + text[close_at:]


def merge(policy_text: str, document: dict[str, object], *, where: str = "<policy>") -> Merged:
    """*document* (a compiled rule file) added to *policy_text*, and the loader's verdict on the
    result."""
    from certorail.policyfile import PolicyFileError, from_data
    from certorail.schema import SchemaError, parse_policy

    text = policy_text
    added = 0
    fs = document.get("filesystem")
    if isinstance(fs, dict):
        for key, values in fs.items():
            if isinstance(values, list) and values:
                text = _add_locations(text, key, [str(v) for v in values])
    tables = {k: document[k] for k in ("flagset", "program") if k in document}
    if tables:
        added = sum(len(v) for v in tables.values() if isinstance(v, list))
        text = text.rstrip("\n") + "\n\n" + to_toml(tables, fragment=True)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return Merged(text, added, [f"the merged file is not TOML: {e}"])
    try:
        parse_policy(data, where)
    except SchemaError as e:
        return Merged(text, added, list(e.problems))
    try:
        from_data(data, where)
    except PolicyFileError as e:
        return Merged(text, added, [line for line in str(e).splitlines() if line.strip()])
    return Merged(text, added, [])
