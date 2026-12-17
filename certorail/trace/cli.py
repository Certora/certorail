"""``certorail trace``: three verbs.

    certorail trace run [--out DIR] -- CMD [ARG ...]
        run CMD on the host under strace and keep the recording (one file per process plus
        meta.json). The recording is filed under the policy governing the current directory and
        the rule CMD matches, so `suggest -- CMD` finds it again; prints the directory.

    certorail trace suggest [--rule "WORDS"] [--root DIR] [--policy FILE] [--exact] [RECORDING ...] [-- CMD ...]
        the rule's exec table for what the recordings touched beyond its policy-view jail:
        mount-read, mount-write, devices, write-fs, network, exec.spawn, each line with its
        evidence. `suggest -- CMD` takes the rule CMD matches and every recording filed under it;
        `--rule` names the rule by its leading words (or a prefix of them); explicit recordings
        say which recordings, and carry their rule with them. A command no rule matches is
        proposed as a new rule of that program.

    certorail trace gaps --unjailed RECORDING ... --jailed RECORDING ...
        what a run under the policy (recorded as `trace run -- certorail-run ...`) was refused
        that the unjailed run reached: the grants still owed.
"""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Sequence

from certorail.policy import Policy, Program, Validation
from certorail.sandbox.facts import Disk, Recorded
from certorail.trace.strace import Meta, Trace, read_trace

__all__ = ["main"]

_STRACE_FILTER = "trace=%file,%process,%network,getdents64,getdents,fchdir,fchmod,fchown,ftruncate,fsetxattr,fremovexattr"


# -- where recordings live ---------------------------------------------------------------------------------


def _traces_home() -> pathlib.Path:
    from certorail.world import home

    return home() / ".cache" / "certorail" / "trace"


def _namespace(policy_file: pathlib.Path | None, rule_words: Sequence[str] | None, program: str) -> pathlib.Path:
    """Under the traces' home: the policy's directory (its path, slashes made dashes), then the
    rule's leading words -- or ``unmatched`` and the program, for a command no rule matched."""
    if policy_file is None:
        policy_dir = "default"
    else:
        policy_dir = str(policy_file).strip("/").replace("/", "-")
    if rule_words:
        rule_dir = "+".join(w.replace("/", "~") for w in rule_words)
    else:
        rule_dir = "unmatched/" + pathlib.PurePath(program).name
    return _traces_home() / policy_dir / rule_dir


def _recordings_under(directory: pathlib.Path) -> list[pathlib.Path]:
    if not directory.is_dir():
        return []
    return sorted(d for d in directory.iterdir() if (d / "meta.json").is_file())


# -- the policy and its rules ----------------------------------------------------------------------------------


def _ambient(root: pathlib.Path, policy_path: pathlib.Path | None):
    """The policy for *root* (``host.load_policy``) and the file it came from, None for the
    built-in default."""
    from certorail.host import load_policy
    from certorail.policydir import AmbientPolicyError, find_policy

    loaded = load_policy(policy_path, root)
    if policy_path is not None:
        return loaded, policy_path.resolve()
    try:
        found = find_policy(root)
    except AmbientPolicyError as e:
        raise SystemExit(str(e))
    return loaded, (None if found is None else found[0])


def _rule_for(policy: Policy, words: Sequence[str], *, what: str) -> Program | Validation | None:
    from certorail.trace.suggest import AmbiguousRule, find_rule

    try:
        return find_rule(policy, words)
    except AmbiguousRule as e:
        raise SystemExit(f"certorail trace: {what}: {e}")


def _words_of(rule: Program | Validation) -> tuple[str, ...]:
    return rule.leading_words if isinstance(rule, Program) else (rule.name,)


# -- run --------------------------------------------------------------------------------------------------------


def _record(out: pathlib.Path | None, root: pathlib.Path, command: list[str]) -> int:
    strace = shutil.which("strace")
    if strace is None:
        print("certorail trace: strace is not on PATH (Debian/Ubuntu: apt install strace)", file=sys.stderr)
        return 2
    if not command:
        print("certorail trace run: a command is needed after --", file=sys.stderr)
        return 2
    from certorail.world import home

    loaded, policy_file = _ambient(root, None)
    rule = _rule_for(loaded.policy, command, what=f"the command {' '.join(command)!r}")
    words = None if rule is None else _words_of(rule)
    started = datetime.datetime.now()
    if out is None:
        out = _namespace(policy_file, words, command[0]) / f"{started:%Y%m%d-%H%M%S}"
    out.mkdir(parents=True, exist_ok=True)
    tmpdir = os.environ.get("TMPDIR")
    executable = shutil.which(command[0])
    meta = Meta(
        tuple(command), pathlib.Path.cwd(), home(),
        None if tmpdir is None else pathlib.Path(tmpdir), None if executable is None else pathlib.Path(executable),
        started.isoformat(timespec="seconds"), None, policy_file, words,
    )
    (out / "meta.json").write_text(json.dumps(meta.to_json(), indent=1), encoding="utf-8")
    argv = [strace, "-f", "-ff", "-ttt", "-yy", "-qq", "-s", "65535", "-e", _STRACE_FILTER, "-o", str(out / "trace"), "--", *command]
    status = subprocess.call(argv)
    meta = Meta(meta.argv, meta.cwd, meta.home, meta.tmpdir, meta.executable, meta.started, status, meta.policy, meta.rule)
    (out / "meta.json").write_text(json.dumps(meta.to_json(), indent=1), encoding="utf-8")
    which = (f"rule {' '.join(words)!r} of {policy_file or 'the default policy'}" if words
             else f"no rule of {policy_file or 'the default policy'} matches; filed as unmatched")
    print(f"certorail trace: recorded (exit {status}); {which}\n{out}", file=sys.stderr)
    print(out)
    return 0


# -- suggest -------------------------------------------------------------------------------------------------------


def _traces(dirs: Sequence[pathlib.Path]) -> list[Trace]:
    out: list[Trace] = []
    for d in dirs:
        if not (d / "meta.json").is_file():
            raise SystemExit(f"certorail trace: {d} is not a recording (no meta.json)")
        out.append(read_trace(d))
    return out


def _suggest(rule_words: list[str] | None, root: pathlib.Path, policy_path: pathlib.Path | None, dirs: list[pathlib.Path],
             command: list[str], exact: bool, show_unread: bool) -> int:
    from certorail.sandbox.run import Backend
    from certorail.trace.suggest import label, render, suggest, synthetic_rule
    from certorail.world import home

    loaded, policy_file = _ambient(root, policy_path)
    policy = loaded.policy
    rule: Program | Validation | None = None
    note = ""
    if command:
        rule = _rule_for(policy, command, what=f"the command {' '.join(command)!r}")
        if rule is None:
            rule = synthetic_rule(command)
            note = f"no rule of {policy_file or 'the default policy'} matches {' '.join(command)!r}: proposing a new rule of {command[0]}"
        if not dirs:
            dirs = _recordings_under(_namespace(policy_file, None if note else _words_of(rule), command[0]))
            if not dirs:
                raise SystemExit(f"certorail trace: no recordings of {' '.join(command)!r}; make one: certorail trace run -- {' '.join(command)}")
    elif rule_words:
        rule = _rule_for(policy, rule_words, what=f"--rule {' '.join(rule_words)!r}")
        if rule is None:
            names = [label(p) for p in policy.programs] + [v.name for v in policy.validations]
            raise SystemExit(f"certorail trace: no rule {' '.join(rule_words)!r} in the policy; the rules are: {', '.join(names) or 'none'}")
        if not dirs:
            dirs = _recordings_under(_namespace(policy_file, _words_of(rule), rule_words[0]))
            if not dirs:
                raise SystemExit(f"certorail trace: no recordings filed under {label(rule)!r}; `certorail trace run -- ...` makes one")
    elif not dirs:
        raise SystemExit("certorail trace suggest: say which run: `-- CMD ...`, `--rule WORDS`, or recordings")
    traces = _traces(dirs)
    if rule is None:
        # the recordings know their rule, from when they were made
        for t in traces:
            if t.meta.rule:
                rule = _rule_for(policy, t.meta.rule, what=f"the recording's rule {' '.join(t.meta.rule)!r}")
                if rule is not None:
                    break
        if rule is None:
            argv = next((t.meta.argv for t in traces if t.meta.argv), ())
            if not argv:
                raise SystemExit("certorail trace: these recordings name no rule and no command; pass --rule")
            rule = synthetic_rule(argv)
            note = f"no rule matches the recorded command {' '.join(argv)!r}: proposing a new rule of {argv[0]}"
    print(f"certorail trace: {sum(len(t.events) for t in traces)} events in {len(traces)} recording{'s' if len(traces) != 1 else ''}"
          f" for {label(rule)!r}", file=sys.stderr)
    if note:
        print(f"certorail trace: {note}", file=sys.stderr)
    if show_unread:
        for t in traces:
            for line in t.samples:
                print(f"unread: {line}", file=sys.stderr)
    # the facts are asked once per path and remembered: a build touches a path thousands of times
    s = suggest(traces, policy, rule, root, loaded.world, Backend.of().toolchain, home(), Recorded(Disk()))
    print(render(s, exact=exact))
    return 0


def _gaps(unjailed: Sequence[pathlib.Path], jailed: Sequence[pathlib.Path]) -> int:
    from certorail.trace.suggest import gaps, render_gaps

    print(render_gaps(gaps(_traces(unjailed), _traces(jailed), Recorded(Disk()))))
    return 0


# -- the command line -------------------------------------------------------------------------------------------


def _split(args: list[str]) -> tuple[list[str], list[str]]:
    if "--" in args:
        at = args.index("--")
        return args[:at], args[at + 1:]
    return args, []


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="certorail trace", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    verbs = parser.add_subparsers(dest="verb", required=True, metavar="VERB")
    run = verbs.add_parser("run", help="record a command's run with strace")
    run.add_argument("--out", type=pathlib.Path, default=None, help="where to keep the recording (default: filed by policy and rule)")
    run.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd(), help="the sandbox root whose policy applies (default: the current directory)")
    suggest_p = verbs.add_parser("suggest", help="a rule's exec table from recordings")
    suggest_p.add_argument("--rule", default=None, help="the rule: its leading words, or a prefix of them, or a validation's name")
    suggest_p.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd(), help="the sandbox root (default: the current directory)")
    suggest_p.add_argument("--policy", type=pathlib.Path, default=None, help="a policy document instead of the ambient one")
    suggest_p.add_argument("--exact", action="store_true", help="no folding: every touched path, one line each")
    suggest_p.add_argument("--show-unread", action="store_true", help="print the trace lines the parser could not read")
    suggest_p.add_argument("recordings", type=pathlib.Path, nargs="*")
    gaps_p = verbs.add_parser("gaps", help="what a jailed run was refused that an unjailed run reached")
    gaps_p.add_argument("--unjailed", type=pathlib.Path, nargs="+", required=True)
    gaps_p.add_argument("--jailed", type=pathlib.Path, nargs="+", required=True)
    head, command = _split(args)
    if head[:1] == ["run"]:
        ns = run.parse_args(head[1:])
        return _record(ns.out, ns.root.resolve(), command)
    ns = parser.parse_args(head)
    if ns.verb == "suggest":
        words = None if ns.rule is None else ns.rule.split()
        return _suggest(words, ns.root.resolve(), ns.policy, list(ns.recordings), command, ns.exact, ns.show_unread)
    return _gaps(ns.unjailed, ns.jailed)
