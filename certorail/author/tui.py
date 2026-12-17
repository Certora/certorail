"""The rule editor: a Textual app with the rule language on the left, completions in a popup at
the cursor, and on the right the TOML the text compiles to -- live -- with every diagnostic the
policy loader has about it.

Keys: Tab or Enter take the highlighted completion, Escape closes the popup, Ctrl+Space asks for
completions, F2 (or Ctrl+S) saves the rule file, F3 writes the TOML beside it, F4 adds the rules
to the policy governing the root (shown only where there is one), F1 shows the language, Ctrl+Q
quits.
"""
import pathlib
from dataclasses import dataclass

from rich.syntax import Syntax
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.geometry import Offset
from textual.timer import Timer
from textual.widgets import Footer, Header, OptionList, Static, TextArea
from textual.widgets.option_list import Option

from certorail.author.compile import compile_text
from certorail.author.complete import Completion, complete
from certorail.author.lang import __doc__ as LANGUAGE

__all__ = ["AuthorApp"]


def ambient_policy(root: pathlib.Path) -> pathlib.Path | None:
    """The policy file governing *root*, None for the built-in default or a broken setup."""
    from certorail.policydir import AmbientPolicyError, find_policy

    try:
        found = find_policy(root)
    except AmbientPolicyError:
        return None
    return None if found is None else found[0]


@dataclass
class _Pending:
    start: int
    completions: list[Completion]


def _index(text: str, location: tuple[int, int]) -> int:
    """The offset in *text* of a (row, column) location, as the text area counts them."""
    row, column = location
    lines = text.split("\n")
    return sum(len(line) + 1 for line in lines[:row]) + column


def _location(text: str, index: int) -> tuple[int, int]:
    head = text[:index]
    row = head.count("\n")
    return row, index - (head.rfind("\n") + 1)


class RuleEditor(TextArea):
    """The text area, with the popup's keys taken before it sees them."""

    async def _on_key(self, event: events.Key) -> None:
        app = self.app
        if isinstance(app, AuthorApp):
            if app.popup_open:
                if event.key in ("tab", "enter"):
                    if app.highlighted is not None:
                        event.prevent_default()
                        event.stop()
                        app.accept()
                        return
                    app.dismiss_popup()   # nothing picked: the key means what it always means
                elif event.key == "escape":
                    event.prevent_default()
                    event.stop()
                    app.dismiss_popup()
                    return
                elif event.key in ("down", "up"):
                    event.prevent_default()
                    event.stop()
                    app.move(1 if event.key == "down" else -1)
                    return
            if event.key == "ctrl+space":
                event.prevent_default()
                event.stop()
                app.request_completions(force=True)
                return
        await super()._on_key(event)


class AuthorApp(App[None]):
    CSS = """
    Screen { layers: base popup; }
    #body { height: 1fr; }
    #editor { width: 3fr; }
    #side { width: 2fr; border-left: solid $accent; }
    #tomlbox { height: 2fr; }
    #toml { padding: 0 1; }
    #problems { height: 1fr; padding: 0 1; border-top: solid $accent; color: $warning; }
    #help { display: none; layer: popup; width: 90; height: 80%; offset: 4 2; border: round $accent;
            background: $surface; padding: 0 1; }
    #popup { layer: popup; display: none; width: 60; max-height: 12; border: round $accent; background: $surface; }
    """
    BINDINGS = [
        Binding("f2", "save", "Save"),
        Binding("ctrl+s", "save", "Save", show=False),
        Binding("f3", "export", "Write TOML"),
        Binding("f4", "add_to_policy", "Add to policy"),
        Binding("f1", "help", "Language"),
        Binding("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self, path: pathlib.Path | None, root: pathlib.Path, text: str | None = None) -> None:
        super().__init__()
        self.path = path
        self.root = root
        self.policy_file = ambient_policy(root)
        self.initial = text if text is not None else (path.read_text(encoding="utf-8") if path is not None and path.is_file() else "")
        self.pending: _Pending | None = None
        self.popup_open = False
        self._popup_at = -1   # the cursor offset the open popup was computed for
        self._timer: Timer | None = None
        self.toml = ""

    # -- layout --

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="body"):
            yield RuleEditor(self.initial, id="editor", show_line_numbers=True, soft_wrap=False, tab_behavior="indent")
            with Vertical(id="side"):
                with VerticalScroll(id="tomlbox"):
                    yield Static("", id="toml")
                yield Static("", id="problems")
        yield OptionList(id="popup")
        yield Static(LANGUAGE or "", id="help")
        yield Footer()

    def on_mount(self) -> None:
        self.title = "certorail author"
        self.sub_title = (str(self.path) if self.path is not None else "unsaved") + (
            f"  ·  policy {self.policy_file}" if self.policy_file is not None else "  ·  no policy governs the root")
        self.query_one(RuleEditor).focus()
        self.refresh_preview()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "add_to_policy":
            return self.policy_file is not None
        return True

    @property
    def editor(self) -> RuleEditor:
        return self.query_one(RuleEditor)

    # -- the preview --

    def on_text_area_changed(self, _event: TextArea.Changed) -> None:
        if self._timer is not None:
            self._timer.stop()
        self._timer = self.set_timer(0.25, self.refresh_preview)
        self.request_completions(force=False)

    def refresh_preview(self) -> None:
        compiled = compile_text(self.editor.text)
        self.toml = compiled.toml
        self.query_one("#toml", Static).update(Syntax(compiled.toml or "# nothing yet", "toml", theme="ansi_dark", word_wrap=True))
        if compiled.ok:
            problems = "OK: the policy loader accepts this" if compiled.toml.strip() else ""
        else:
            problems = "\n".join(f"line {d.line}: {d.message}" if d.line is not None else d.message for d in compiled.diagnostics)
        self.query_one("#problems", Static).update(problems)

    # -- completions --

    def _cursor_index(self) -> int:
        return _index(self.editor.text, self.editor.cursor_location)

    def request_completions(self, *, force: bool) -> None:
        text = self.editor.text
        cursor = self._cursor_index()
        context = complete(text, cursor, self.root)
        typed = text[context.start:cursor]
        # a word typed in full is not completed by itself: Enter then makes a newline, as it should
        completions = [c for c in context.completions if c.insert != typed]
        before = text[cursor - 1] if cursor else ""
        # unasked, the popup opens while a word is being typed, or right after a colon, a slash,
        # a brace or an opening quote -- never after a space or a closing quote
        structural = before in ":/{" or (before == '"' and context.in_string)
        if not completions or (not force and not typed and not structural):
            self.dismiss_popup()
            return
        self.pending = _Pending(context.start, completions)
        self._popup_at = cursor
        popup = self.query_one("#popup", OptionList)
        popup.clear_options()
        width = max((len(c.label) for c in completions), default=10)
        popup.add_options([Option(f"{c.label.ljust(width)}  {c.detail}" if c.detail else c.label, id=str(i))
                           for i, c in enumerate(completions[:60])])
        # typing a word, or asking: the first item is picked, Tab or Enter takes it; a popup that
        # only shows what could come next picks nothing until Down does, so Enter stays a newline
        popup.highlighted = 0 if typed or force else None
        x, y = self.editor.cursor_screen_offset
        popup.offset = Offset(max(0, min(x, self.size.width - 62)), min(y + 1, max(0, self.size.height - 14)))
        popup.display = True
        self.popup_open = True

    def on_text_area_selection_changed(self, _event: TextArea.SelectionChanged) -> None:
        # the cursor left the spot the popup was made for: a move, a click, Home, End
        if self.popup_open and self._cursor_index() != self._popup_at:
            self.dismiss_popup()

    def dismiss_popup(self) -> None:
        if self.popup_open:
            self.query_one("#popup", OptionList).display = False
            self.popup_open = False
        self.pending = None

    @property
    def highlighted(self) -> int | None:
        return self.query_one("#popup", OptionList).highlighted

    def move(self, step: int) -> None:
        popup = self.query_one("#popup", OptionList)
        count = popup.option_count
        if not count:
            return
        if popup.highlighted is None:
            popup.highlighted = 0 if step > 0 else count - 1
        else:
            popup.highlighted = (popup.highlighted + step) % count

    def accept(self) -> None:
        pending = self.pending
        popup = self.query_one("#popup", OptionList)
        if pending is None or popup.highlighted is None:
            self.dismiss_popup()
            return
        chosen = pending.completions[popup.highlighted]
        editor = self.editor
        text = editor.text
        cursor = self._cursor_index()
        start = _location(text, pending.start)
        end = _location(text, cursor)
        self.dismiss_popup()
        editor.replace(chosen.insert, start, end)
        editor.move_cursor(_location(editor.text, pending.start + len(chosen.insert)))

    def on_option_list_option_selected(self, _event: OptionList.OptionSelected) -> None:
        self.accept()
        self.editor.focus()

    # -- files --

    def action_save(self) -> None:
        path = self.path or pathlib.Path("rules.rule")
        path.write_text(self.editor.text, encoding="utf-8")
        self.path = path
        self.sub_title = str(path)
        self.notify(f"saved {path}")

    def action_export(self) -> None:
        compiled = compile_text(self.editor.text)
        out = (self.path.with_suffix(".toml") if self.path is not None else pathlib.Path("policy.toml"))
        out.write_text(compiled.toml, encoding="utf-8")
        self.notify(f"wrote {out}" + ("" if compiled.ok else " (with problems: see the right pane)"), severity="information" if compiled.ok else "warning")

    def action_add_to_policy(self) -> None:
        from certorail.author.merge import merge

        policy_file = self.policy_file
        if policy_file is None:
            return
        compiled = compile_text(self.editor.text)
        if not compiled.ok:
            self.notify("fix the problems in the right pane first", severity="warning")
            return
        if not compiled.document.get("program") and not compiled.document.get("filesystem"):
            self.notify("nothing to add: no GRANT, READ, WRITE or NO-WRITE", severity="warning")
            return
        merged = merge(policy_file.read_text(encoding="utf-8"), compiled.document, where=str(policy_file))
        if merged.problems:
            self.query_one("#problems", Static).update("the policy would not load with these rules added:\n" + "\n".join(merged.problems))
            self.notify("not added: the policy would not load (see the right pane)", severity="error")
            return
        policy_file.write_text(merged.text, encoding="utf-8")
        self.notify(f"added {merged.added} table{'s' if merged.added != 1 else ''} to {policy_file}")

    def action_help(self) -> None:
        help_ = self.query_one("#help", Static)
        help_.display = not help_.display
