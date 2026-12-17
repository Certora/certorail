"""``certorail author``: the rule language on the command line.

    certorail author edit [FILE.rule] [--root DIR]       the editor, with completions and live TOML
    certorail author compile FILE.rule [--fragment] [-o OUT.toml]
    certorail author check FILE.rule                     compile, report the diagnostics, write nothing
"""
import argparse
import pathlib
import sys
from collections.abc import Sequence

__all__ = ["main"]


def _report(path: pathlib.Path, *, fragment: bool, out: pathlib.Path | None, write: bool) -> int:
    from certorail.author.compile import compile_text

    compiled = compile_text(path.read_text(encoding="utf-8"), fragment=fragment)
    for d in compiled.diagnostics:
        where = f"{path}:{d.line}: " if d.line is not None else f"{path}: "
        print(where + d.message, file=sys.stderr)
    if write and compiled.toml:
        if out is None:
            print(compiled.toml, end="")
        else:
            out.write_text(compiled.toml, encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
    return 1 if compiled.diagnostics else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="certorail author", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    verbs = parser.add_subparsers(dest="verb", required=True, metavar="VERB")
    edit = verbs.add_parser("edit", help="the editor")
    edit.add_argument("file", type=pathlib.Path, nargs="?", default=None)
    edit.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd(), help="the sandbox root the paths complete under")
    comp = verbs.add_parser("compile", help="the TOML a rule file compiles to")
    comp.add_argument("file", type=pathlib.Path)
    comp.add_argument("--fragment", action="store_true", help="no policy-version line: for pasting into a policy")
    comp.add_argument("-o", "--out", type=pathlib.Path, default=None)
    check = verbs.add_parser("check", help="compile and report, write nothing")
    check.add_argument("file", type=pathlib.Path)
    ns = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if ns.verb == "edit":
        from certorail.author.tui import AuthorApp

        AuthorApp(ns.file, ns.root.resolve()).run()
        return 0
    if ns.verb == "compile":
        return _report(ns.file, fragment=ns.fragment, out=ns.out, write=True)
    return _report(ns.file, fragment=False, out=None, write=False)
