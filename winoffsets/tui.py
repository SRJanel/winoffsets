"""The TUI: a searchable list of updates and the offsets of the selected one."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.color import Color
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.widgets import DataTable, Footer, Input, Label, Static

from . import browse, sync
from .config import Config
from .db import DB

# What a colour says in the two lists, and the theme colour it is taken from.
# Another theme (ctrl+p) recolours them with the rest of the screen.
INK = {
    "module": "text-primary",   # a file and its version
    "value": "text-success",    # read from the PDB
    "warn": "text-warning",     # located by a byte pattern, or waiting for r
    "gap": "text-error",        # no value can be had for this file
    "plain": "foreground",
}
MATCH = Style(underline=True, dim=False)  # what was typed, in the colour it is found in
QUIET = Style(dim=True)
NOTE_WIDTH = 56  # the longest tracked name: a note must not widen the column


class Box(Input):
    """The input line of a pane. Letters are text here, so the list keys are off."""

    BINDINGS = [
        Binding("enter", "leave", "Back to the list"),
        Binding("down", "below", "Down", show=False),
        Binding("escape", "clear", "Clear"),
    ]

    def action_leave(self) -> None:
        self.app.set_focus(self.app.query_one("#updates"))

    def action_below(self) -> None:
        self.app.set_focus(self.app.query_one("#updates" if self.id == "search" else "#offsets"))

    def action_clear(self) -> None:
        if self.value:
            self.value = ""
        else:
            self.action_leave()


class Tui(App):
    TITLE = "winoffsets"
    CSS = """
    #panes { height: 1fr; }
    .pane { background: $surface; border-top: solid $panel; border-title-color: $foreground; }
    .pane:focus-within { border-top: solid $border; border-title-style: bold; }
    #offsets-pane { width: 1fr; border-left: solid $panel; }
    #panes.stacked { layout: vertical; }
    #panes.stacked #updates-pane { height: auto; max-height: 40%; }
    #panes.stacked #updates { height: auto; max-height: 100%; }
    #panes.stacked #offsets-pane { height: 1fr; border-left: none; }
    .prompt { height: 1; }
    .key { width: 3; content-align: center middle; color: $footer-key-foreground; text-style: bold; }
    DataTable {
        height: 1fr;
        scrollbar-size-vertical: 1;
        scrollbar-background: $surface; scrollbar-background-hover: $surface;
        scrollbar-background-active: $surface;
        scrollbar-color: $panel; scrollbar-color-hover: $primary; scrollbar-color-active: $primary;
        scrollbar-corner-color: $surface;
    }
    #updates { overflow-x: hidden; }
    #offsets { scrollbar-size-horizontal: 1; }
    #same, #status {
        height: 1; padding: 0 1; color: $text-muted; text-wrap: nowrap; text-overflow: ellipsis;
    }
    #same { display: none; }
    #same.shown { display: block; }
    #status.busy { color: $text-accent; }
    #status.ok { color: $text-success; }
    #status.error { color: $text-error; }
    """
    BINDINGS = [
        Binding("/", "focus('search')", "Search",
                tooltip="Search the updates: build, KB, Windows version, date"),
        Binding("f", "focus('filter')", "Filter",
                tooltip="Keep the offsets whose name or module contains what you type"),
        Binding("escape", "focus('updates')", "List", show=False),
        Binding("r", "resolve", "Resolve",
                tooltip="Download and read what is missing for the selected update"),
        Binding("e", "export", "Export",
                tooltip="Write the offsets of the selected update to a JSON file here"),
        Binding("p", "pull(False)", "Pull files",
                tooltip="Download the binaries of the selected update into pulled/"),
        Binding("P", "pull(True)", "with PDBs", tooltip="The same, with their PDBs"),
        Binding("U", "update", "Update all",
                tooltip="Fetch the updates released since and resolve them. This can take long."),
        Binding("q", "stop", "Quit"),
    ]
    LIST_KEYS = {"focus", "resolve", "export", "pull", "update", "stop"}

    def __init__(self, cfg: Config, db: DB) -> None:
        super().__init__()
        self.cfg, self.db = cfg, db
        self.all_updates: list[browse.Update] = []
        self.shown: dict[str, browse.Update] = {}
        self.shown_as: dict[str, str] = {}  # the build number each row is listed under
        self.current: browse.Update | None = None
        self.views: list[browse.ModuleView] = []
        self.busy = False
        self.ink: dict[str, Style] = {}
        self.stats = ""
        self.told = ("", "")
        self.said = 0
        self.updates_width = 80

    def compose(self) -> ComposeResult:
        with Horizontal(id="panes"):
            with Vertical(id="updates-pane", classes="pane"):
                with Horizontal(classes="prompt"):
                    yield Label("/", classes="key")
                    yield Box(placeholder="search: build, KB, Windows version, date",
                              id="search", compact=True)
                yield DataTable(id="updates", cursor_type="row", zebra_stripes=True)
            with Vertical(id="offsets-pane", classes="pane"):
                yield Static(id="same")
                with Horizontal(classes="prompt"):
                    yield Label("f", classes="key")
                    yield Box(placeholder="filter: offset or module name",
                              id="filter", compact=True)
                # Read, not picked from: no cursor, the arrows scroll it. (A table with
                # cursor_type "none" is painted unevenly right of its columns.)
                yield DataTable(id="offsets", cursor_type="row", show_cursor=False,
                                zebra_stripes=True)
        yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        self.theme_changed_signal.subscribe(self, lambda _theme: self.repaint())
        self.mix_inks()
        self.reload()
        self.say()
        self.query_one("#updates").focus()

    def on_resize(self) -> None:
        self.arrange()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        # In a box these keys are letters: the footer does not offer them there.
        return not (isinstance(self.focused, Input) and action in self.LIST_KEYS)

    def arrange(self) -> None:
        # Side by side when both lists fit at full width, stacked below that.
        stacked = self.size.width < self.updates_width + 90
        self.query_one("#panes").set_class(stacked, "stacked")
        self.query_one("#updates-pane").styles.width = "1fr" if stacked else self.updates_width

    def mix_inks(self) -> None:
        colours = self.get_css_variables()
        self.ink = {
            role: Style(color=Color.parse(colours[name]).rich_color) for role, name in INK.items()
        }

    def repaint(self) -> None:
        """Another theme was chosen: the cells carry their colours, so they are drawn again."""
        self.mix_inks()
        self.show_updates()
        self.say(*self.told)

    def reload(self) -> None:
        self.all_updates = browse.list_updates(self.cfg, self.db)
        self.stats = browse.stats(self.cfg, self.db, brief=True)
        table = self.query_one("#updates", DataTable)
        table.clear(columns=True)
        # Widths are those of the whole list, so that typing a search moves nothing.
        widths = [
            max([len(label), *(len(getattr(u, field)) for u in self.all_updates)])
            for label, field in (("Build", "build"), ("Released", "released"),
                                 ("KB", "kb"), ("Windows", "edition"))
        ]
        for label, width in zip(("Build", "Released", "KB", "Windows"), widths):
            table.add_column(label, width=width)
        self.updates_width = sum(widths) + 2 * len(widths) + 1
        self.arrange()
        self.show_updates()

    def show_updates(self) -> None:
        text = self.query_one("#search", Input).value
        table = self.query_one("#updates", DataTable)
        keep = str(self.current.id) if self.current else None
        table.clear()
        terms = browse.terms(self.all_updates, text)
        matches = browse.search(self.all_updates, text)
        self.shown = {str(u.id): u for u in matches}
        self.shown_as = {}
        for u in matches:
            # Versions that share their files are found under any of their build
            # numbers: the row shows the one that was typed.
            names = browse.builds(self.cfg, u)
            build = next((b for b in names if any(t in b for t in terms)),
                         names[0] if u.ubr is None else u.build)
            self.shown_as[str(u.id)] = build
            number, _, rest = build.partition(" ")
            cells = [
                Text.assemble((number, "bold"), (f" {rest}" if rest else "", QUIET)),
                Text(u.released, style=QUIET), Text(u.kb), Text(u.edition),
            ]
            for cell in cells:
                cell.highlight_words(terms, MATCH, case_sensitive=False)
            table.add_row(*cells, key=str(u.id))
        if keep in self.shown:  # stay on the same update after a reload
            table.move_cursor(row=list(self.shown).index(keep))
        total = len(self.all_updates)
        count = f"{total:,}" if len(matches) == total else f"{len(matches):,} of {total:,}"
        self.query_one("#updates-pane").border_title = Text.assemble(" Updates  ", (count, QUIET), " ")
        self.select(self.shown.get(keep) or (matches[0] if matches else None))

    def select(self, update: browse.Update | None) -> None:
        self.current = update
        self.views = browse.details(self.cfg, self.db, update) if update else []
        self.show_offsets()

    def show_offsets(self) -> None:
        table = self.query_one("#offsets", DataTable)
        pane = self.query_one("#offsets-pane")
        same = self.query_one("#same", Static)
        table.clear(columns=True)  # columns too: their width follows what is shown
        table.add_column("Offset")
        table.add_column(Text("Value", justify="right"))
        table.add_column("Source")
        update = self.current
        if update is None:
            pane.border_title = " Offsets "
            same.set_class(False, "shown")
            self.tell(table, "No update matches. Search a build (19045.5965), a KB, "
                             "a Windows version (server 2022) or a date (2025-06).")
            return
        shown_as = self.shown_as.get(str(update.id), update.build)
        builds = browse.builds(self.cfg, update)
        same.set_class(len(builds) > 1, "shown")
        same.update(Text(f"Same update and files: {', '.join(b for b in builds if b != shown_as)} "
                         f"(file versions say {update.line})"))

        asked = self.query_one("#filter", Input).value
        words = asked.lower().split()
        total = kept = 0
        for view in self.views:
            total += len(view.offsets)
            rows = [o for o in view.offsets
                    if all(w in f"{view.module} {o['name']}".lower() for w in words)]
            if words and not rows and not all(w in view.module.lower() for w in words):
                continue
            kept += len(rows)
            if table.row_count:
                table.add_row("", "", "")
            head = Text.assemble((view.module, self.ink["module"] + Style(bold=True)), "  ",
                                 (view.version or "", QUIET))
            head.highlight_words(words, MATCH, case_sensitive=False)
            table.add_row(head, "", "")
            self.tell(table, *self.note(view), indent="  ")
            for o in rows:
                table.add_row(*self.offset_cells(o, words))
        if not table.row_count:
            self.tell(table, f'Nothing tracked matches "{asked.strip()}". '
                             "What is tracked is listed in offsets.toml.")
        count = f"{kept} of {total} values" if words else f"{total} values"
        pane.border_title = Text.assemble(
            f" {shown_as}  {update.kb}  {update.released}  {update.edition}  ", (count, QUIET), " ")

    def note(self, view: browse.ModuleView) -> tuple[str, str]:
        """What to say under a file name, and in which ink."""
        if view.state == "new":
            return "not resolved yet (press r)", "warn"
        if view.state != "ok":
            return view.detail or view.state, "gap"
        if view.stale:
            return "offsets.toml changed since; values may be incomplete (press r)", "warn"
        carried = f"not in this update; file from {view.carried_from}" if view.carried_from else ""
        twin = "read from a twin file (other version number)" if view.verified == 0 else ""
        return "; ".join(filter(None, [carried, twin])), ""

    def tell(self, table: DataTable, text: str, role: str = "", indent: str = "") -> None:
        style = (self.ink[role] if role else QUIET) + Style(italic=True)
        for line in textwrap.wrap(text, NOTE_WIDTH):
            table.add_row(Text(indent + line, style=style), "", "")

    def offset_cells(self, o, words: list[str]) -> tuple[Text, Text, Text]:
        # The structure or the class is the same on many lines: the last part is what is read.
        owner, dot, leaf = o["name"].rpartition("." if o["kind"] == "field" else "::")
        name = Text.assemble("  ", (owner + dot, QUIET), leaf)
        name.highlight_words(words, MATCH, case_sensitive=False)
        by_pattern = o["source"] == "scan"
        value = Text(f"0x{o['value']:X}", justify="right",
                     style=self.ink["warn" if by_pattern else "value"])
        source = Text("pattern", style=self.ink["warn"]) if by_pattern else Text(o["source"], style=QUIET)
        if o["bits"]:
            source.append(f", bits {o['bits']}", QUIET)
        return name, value, source

    def say(self, text: str = "", kind: str = "") -> None:
        """The bottom line: a message, or what the database holds when there is none."""
        self.told = (text, kind)
        self.said += 1
        line = self.query_one("#status", Static)
        line.set_classes(kind)
        if text:
            line.update(Text(text))  # as it is: a message may contain brackets
            if kind == "ok":  # a result is read once, an error stays
                said = self.said
                self.set_timer(8, lambda: said == self.said and self.say())
            return
        stats = Text(self.stats.replace(" | ", " \N{MIDDLE DOT} "))
        stats.highlight_regex(r"\d[\d,./-]*", self.ink["plain"])  # the numbers stand out
        line.update(stats)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "search":
            self.show_updates()
        else:
            self.show_offsets()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        table = event.data_table
        if table.id != "updates" or not table.row_count:
            return
        # The row under the cursor now, not the one the event was sent for.
        key = table.coordinate_to_cell_key(Coordinate(table.cursor_row, 0)).row_key.value
        update = self.shown.get(str(key))
        if update is not None and update is not self.current:
            self.select(update)

    def action_stop(self) -> None:
        self.exit()

    def action_export(self) -> None:
        if self.current is None:
            return
        path = Path(f"offsets_{self.current.build.split(' ')[0]}_{self.current.kb.split(',')[0]}.json")
        data = browse.update_as_dict(self.cfg, self.db, self.current)
        path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        self.say(f"Wrote {path}", "ok")

    def action_pull(self, with_pdb: bool) -> None:
        if self.current is not None and not self.busy:
            self.busy = True
            self.say(f"Downloading binaries for {self.current.build}...", "busy")
            self._pull(self.current, with_pdb)

    def action_resolve(self) -> None:
        if self.current is not None and not self.busy:
            self.busy = True
            self.say(f"Resolving {self.current.build}...", "busy")
            self._resolve(self.current)

    def action_update(self) -> None:
        if not self.busy:
            self.busy = True
            self.say("Checking for new updates...", "busy")
            self._update()

    # Workers use their own DB connection: SQLite connections are per-thread.

    def _log(self, line: str) -> None:
        self.call_from_thread(self.say, line.strip(), "busy")

    @work(thread=True)
    def _pull(self, update: browse.Update, with_pdb: bool) -> None:
        db = DB(self.cfg.db_path)
        kind = "ok"
        try:
            out = Path("pulled") / f"{update.build.split(' ')[0]}_{update.kb.split(',')[0]}"
            files = browse.pull(self.cfg, db, update, out, with_pdb=with_pdb)
            message = f"{len(files)} files in {out}/"
        except Exception as exc:
            message, kind = f"Pull failed: {exc}", "error"
        finally:
            db.close()
        self.call_from_thread(self._done, message, kind, False)

    @work(thread=True)
    def _update(self) -> None:
        db = DB(self.cfg.db_path)
        kind = "ok"
        try:
            tally = sync.everything(self.cfg, db, log=self._log)
            message = f"Up to date ({sum(tally.values())} binaries resolved)"
        except Exception as exc:
            message, kind = f"Update failed: {exc}", "error"
        finally:
            db.close()
        self.call_from_thread(self._done, message, kind, True)

    @work(thread=True)
    def _resolve(self, update: browse.Update) -> None:
        db = DB(self.cfg.db_path)
        kind = "ok"
        try:
            pick = lambda updates: [u for u in updates if u.id == update.id]  # noqa: E731
            _, tally = sync.some(self.cfg, db, pick, refresh_index=False, log=self._log)
            message = f"{update.build}: {sum(tally.values())} binaries resolved"
        except Exception as exc:
            message, kind = f"Resolve failed: {exc}", "error"
        finally:
            db.close()
        self.call_from_thread(self._done, message, kind, True)

    def _done(self, message: str, kind: str, reload: bool) -> None:
        self.busy = False
        if reload:
            self.reload()
        self.say(message, kind)


def run(cfg: Config, db: DB) -> None:
    Tui(cfg, db).run()
