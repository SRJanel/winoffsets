"""The TUI: a searchable list of updates and the offsets of the selected one."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path

from rich.style import Style
from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.color import Color
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.geometry import Offset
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


def mark(text: Text, terms: list[str]) -> Text:
    """Underline what was typed wherever it is found in *text*."""
    if terms:  # without any, Rich would add an empty span at every character
        text.highlight_words(terms, MATCH, case_sensitive=False)
    return text

# Programs that put their input on the clipboard, and the variable naming the
# display each one needs.
CLIPBOARDS = (
    (("wl-copy",), "WAYLAND_DISPLAY"),
    (("xclip", "-selection", "clipboard"), "DISPLAY"),
    (("xsel", "--clipboard", "--input"), "DISPLAY"),
    (("pbcopy",), None),
    (("clip.exe",), None),
)


def to_clipboard(text: str) -> bool:
    """Hand *text* to the first clipboard program that takes it. False when none did."""
    for command, display in CLIPBOARDS:
        if (display is None or os.environ.get(display)) and shutil.which(command[0]):
            try:
                done = subprocess.run(command, input=text.encode(), timeout=3,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                continue
            if done.returncode == 0:
                return True
    return False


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


class Offsets(DataTable):
    """The offsets of the selected update. A click or Enter on a line copies its value."""

    BINDINGS = [Binding("enter", "copy", "Copy")]

    def on_click(self, event: events.Click) -> None:
        self.app.copy_value(event.style.meta.get("row", -1), event.screen_offset)

    def action_copy(self) -> None:
        # No pointer to show the hint at: it goes next to the line.
        line = self.region.y + 1 + self.cursor_row - round(self.scroll_y)
        self.app.copy_value(self.cursor_row, Offset(self.region.x + 2, line))


class Tui(App):
    TITLE = "winoffsets"
    CSS = """
    Screen { layers: lists above; }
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
    /* The line under the pointer or the cursor is lit, and keeps its colours.
       Without the focus the cursor is not shown. */
    #offsets > .datatable--cursor { background: $surface; text-style: none; }
    #offsets > .datatable--hover { background: $panel; text-style: none; }
    #offsets:focus > .datatable--cursor { background: $panel-lighten-2; text-style: none; }
    #same, #status {
        height: 1; padding: 0 1; color: $text-muted; text-wrap: nowrap; text-overflow: ellipsis;
    }
    #same { display: none; height: auto; text-wrap: wrap; }
    #same.shown { display: block; }
    #status.busy { color: $text-accent; }
    #status.ok { color: $text-success; }
    #status.error { color: $text-error; }
    #hint {
        layer: above; position: absolute; width: auto; height: 1; padding: 0 1; display: none;
        background: $success-muted; color: $foreground;
    }
    #hint.unsure { background: $warning-muted; }
    """
    BINDINGS = [
        Binding("/", "focus('search')", "Search",
                tooltip="Search the updates: build, KB, Windows version, date"),
        Binding("f", "focus('filter')", "Filter",
                tooltip="Keep the offsets whose name, module or value contains what is typed "
                        "(token, lsasrv, 4B8), and the updates that have one"),
        Binding("escape", "focus('updates')", "List", show=False),
        Binding("r", "resolve", "Resolve",
                tooltip="Download and read what is missing for the selected update"),
        Binding("e", "export", "Export",
                tooltip="Write the offsets of the selected update to a JSON file here"),
        Binding("p", "pull(False)", "Pull",
                tooltip="Download the binaries of the selected update into pulled/"),
        Binding("P", "pull(True)", "with PDBs", key_display="Shift+P",
                tooltip="The same, with their PDBs"),
        Binding("q", "stop", "Quit"),
        # Last: it is the one a narrow terminal cuts.
        Binding("U", "update", "Update all (takes time)", key_display="Shift+U",
                tooltip="Fetch the updates released since and resolve them: the index of every "
                        "module, then each new Server update package (0.1 to 2 GB each)"),
    ]
    LIST_KEYS = {"focus", "resolve", "export", "pull", "update", "stop"}
    HINT_SECONDS = {True: 2, False: 5}  # how long "copied" stays, and "may not be copied"

    def __init__(self, cfg: Config, db: DB) -> None:
        super().__init__()
        self.cfg, self.db = cfg, db
        self.all_updates: list[browse.Update] = []
        self.shown: dict[str, browse.Update] = {}
        self.shown_as: dict[str, str] = {}  # the build number each row is listed under
        self.current: browse.Update | None = None
        self.views: list[browse.ModuleView] = []
        self.values: dict[int, str] = {}  # line of the offsets list -> the value a click copies
        self.lookup: browse.Lookup | None = None  # what limits the updates to a filter, once read
        self.reading: Iterator | None = None  # the reading of it, while it lasts
        self.listed: tuple | None = None  # what the updates list was last drawn from
        self.matched = 0  # updates the search keeps, whatever the filter
        self.busy = False
        self.ink: dict[str, Style] = {}
        self.stats = ""
        self.told = ("", "")
        self.said = self.hinted = 0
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
                    yield Box(placeholder="filter: offset name, module name, or value such as 0x4B8",
                              id="filter", compact=True)
                yield Offsets(id="offsets", cursor_type="row", zebra_stripes=True,
                              cursor_foreground_priority="renderable")
        yield Static(id="status")
        yield Footer(compact=True)  # one space between keys: they all fit 122 columns
        yield Label(id="hint")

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
        self.listed = None
        self.show_updates()
        self.say(*self.told)

    def reload(self) -> None:
        self.all_updates = browse.list_updates(self.cfg, self.db)
        self.stats = browse.stats(self.cfg, self.db, brief=True)
        # What was being read was read from the list of before: it is dropped.
        self.lookup = self.listed = self.reading = None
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
        self.call_after_refresh(self.warm_up)

    # The filter also says which updates are listed. That takes every tracked
    # value and the files of every update: over a second of work for the whole
    # list. It is read once the list is drawn, a step at a time, so that a key
    # never waits more than a step.

    def warm_up(self) -> None:
        self.reading = browse.lookup(self.cfg, self.db, self.all_updates)
        self.read_on(self.reading)

    def read_on(self, reading: Iterator) -> None:
        if reading is not self.reading:  # the list was loaded again: another reading goes on
            return
        found, until = None, time.monotonic() + 0.01
        try:
            while found is None and time.monotonic() < until:
                found = next(reading)
        except Exception as exc:
            self.reading = None
            self.say(f"The filter cannot limit the list of updates: {exc}", "error")
        else:
            if found is None:
                self.set_timer(0.002, lambda: self.read_on(reading))
                return
            self.reading, self.lookup = None, found
        if self.query_one("#filter", Input).value.strip():
            self.show_updates()

    def show_updates(self) -> None:
        text = self.query_one("#search", Input).value
        asked = self.query_one("#filter", Input).value.strip()
        table = self.query_one("#updates", DataTable)
        keep = str(self.current.id) if self.current else None
        terms = browse.terms(self.all_updates, text)
        matches = browse.search(self.all_updates, text)
        self.matched = len(matches)
        wanted = browse.filter_terms(asked)
        limited = bool(wanted) and self.lookup is not None
        if limited:  # only the updates in which the filter keeps something
            matches = browse.updates_with(self.lookup, matches, wanted)
        listing = ([u.id for u in matches], terms)
        if listing != self.listed:  # typing in the filter often leaves the list as it is
            self.listed = listing
            table.clear()
            self.shown = {str(u.id): u for u in matches}
            self.shown_as = {}
            for u in matches:
                # Versions that share their files are found under any of their build
                # numbers: the row shows the one that was typed.
                names = browse.builds(self.cfg, u)
                build = next((b for b in names if any(t in b for t in terms)),
                             browse.label(self.cfg, u))
                self.shown_as[str(u.id)] = build
                number, _, rest = build.partition(" ")
                cells = [
                    Text.assemble((number, "bold"), (f" {rest}" if rest else "", QUIET)),
                    Text(u.released, style=QUIET), Text(u.kb), Text(u.edition),
                ]
                table.add_row(*(mark(cell, terms) for cell in cells), key=str(u.id))
            if keep in self.shown:  # stay on the same update
                table.move_cursor(row=list(self.shown).index(keep))
        total = len(self.all_updates)
        count = f"{total:,}" if len(matches) == total else f"{len(matches):,} of {total:,}"
        how = (f'  with "{asked}"' if limited else
               f'  looking for "{asked}"...' if wanted and self.reading else "")
        self.query_one("#updates-pane").border_title = Text.assemble(
            " Updates  ", (count, QUIET), (how, QUIET), " ")
        self.select(self.shown.get(keep) or (matches[0] if matches else None))

    def select(self, update: browse.Update | None) -> None:
        self.current = update
        self.views = browse.details(self.cfg, self.db, update) if update else []
        self.show_offsets()

    def show_offsets(self) -> None:
        table = self.query_one("#offsets", DataTable)
        pane = self.query_one("#offsets-pane")
        same = self.query_one("#same", Static)
        asked = self.query_one("#filter", Input).value.strip()
        wanted = browse.filter_terms(asked)
        table.clear(columns=True)  # columns too: their width follows what is shown
        table.add_column("Offset")
        table.add_column(Text("Value", justify="right"))
        table.add_column("Source")
        self.values = {}
        update = self.current
        if update is None:
            pane.border_title = " Offsets "
            same.set_class(False, "shown")
            searched = self.query_one("#search", Input).value.strip()
            if wanted and self.matched:  # the search keeps updates, the filter none of them
                self.tell(table, f'No update has an offset matching "{asked}"'
                                 + (" among those the search keeps." if searched else
                                    ". What is tracked is listed in offsets.toml."))
            else:
                self.tell(table, "No update matches. Search a build (19045.5965), a KB, "
                                 "a Windows version (server 2022) or a date (2025-06)."
                                 + (" A value goes in the filter: press f."
                                    if "0x" in searched.lower() else ""))
            return
        shown_as = self.shown_as.get(str(update.id), update.build)
        equal = browse.same_as(self.cfg, update, shown_as)
        same.set_class(bool(equal), "shown")
        same.update(Text(equal))

        total = kept = 0
        for view in self.views:
            total += len(view.offsets)
            rows = browse.kept(view, wanted)
            if rows is None:
                continue
            kept += len(rows)
            if table.row_count:
                table.add_row("", "", "")
            # The version is not searched: what was typed is underlined in the name only.
            head = mark(Text(view.module, self.ink["module"] + Style(bold=True)), wanted)
            table.add_row(head.append(f"  {view.version or ''}", QUIET), "", "")
            self.tell(table, *self.note(view), indent="  ")
            for o in rows:
                name, value, source = self.offset_cells(o, wanted)
                self.values[table.row_count] = value.plain
                table.add_row(name, value, source)
        if not table.row_count:  # only until the list of updates is limited to the filter
            self.tell(table, f'Nothing matches "{asked}" in this update.')
        count = f"{kept} of {total} values" if wanted else f"{total} values"
        pane.border_title = Text.assemble(
            f" {shown_as}  {update.kb}  {update.released}  {update.edition}  ", (count, QUIET), " ")

    def note(self, view: browse.ModuleView) -> tuple[str, str]:
        """What to say under a file name, and in which ink."""
        if view.state == "new":
            return "not resolved yet (press r)", "warn"
        if view.stale:
            return "offsets.toml changed since; values may be incomplete (press r)", "warn"
        if view.state == "no_pdb":
            return browse.NO_PDB, "gap"
        if view.state != "ok":
            return view.detail or view.state, "gap"
        carried = f"not in this update; file from {view.carried_from}" if view.carried_from else ""
        twin = browse.TWIN if view.verified == 0 else ""
        return "; ".join(filter(None, [carried, twin])), ""

    def tell(self, table: DataTable, text: str, role: str = "", indent: str = "") -> None:
        style = (self.ink[role] if role else QUIET) + Style(italic=True)
        for line in textwrap.wrap(text, NOTE_WIDTH):
            table.add_row(Text(indent + line, style=style), "", "")

    def offset_cells(self, o, wanted: list[str]) -> tuple[Text, Text, Text]:
        # The structure or the class is the same on many lines: the last part is what is read.
        owner, dot, leaf = o["name"].rpartition("." if o["kind"] == "field" else "::")
        name = mark(Text.assemble("  ", (owner + dot, QUIET), leaf), wanted)
        by_pattern = o["source"] == "scan"
        value = mark(Text(f"0x{o['value']:X}", justify="right",
                          style=self.ink["warn" if by_pattern else "value"]), wanted)
        source = Text("pattern", style=self.ink["warn"]) if by_pattern else Text(o["source"], style=QUIET)
        if o["bits"]:
            source.append(f", bits {o['bits']}", QUIET)
        return name, value, source

    def copy_value(self, line: int, at: Offset) -> None:
        value = self.values.get(line)
        if value is None:  # a file name, a note, an empty line
            return
        sure = to_clipboard(value)
        # The terminal is asked too (OSC 52): over SSH it is the only way to the
        # clipboard of the machine in front of the user. It does not answer, so
        # "copied" is only said when a program took the value.
        self.copy_to_clipboard(value)
        self.hint(f"copied {value}" if sure else
                  f"{value} may not be copied: install wl-clipboard or xclip", at, sure)

    def hint(self, text: str, at: Offset, sure: bool) -> None:
        """A few words next to the pointer, gone after a moment."""
        label = self.query_one("#hint", Label)
        label.update(Text(text))
        label.set_class(not sure, "unsure")
        column = max(0, min(at.x + 2, self.size.width - len(text) - 2))
        label.styles.offset = (column, at.y - 1 if at.y > 0 else at.y + 1)
        label.display = True
        self.hinted += 1
        hinted = self.hinted
        self.set_timer(self.HINT_SECONDS[sure],
                       lambda: hinted == self.hinted and setattr(label, "display", False))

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
        self.show_updates()  # the search and the filter both say which updates are listed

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

    def stem(self, update: browse.Update) -> str:
        """What the files written for an update are named after: '19045_KB5060533'."""
        return f"{browse.label(self.cfg, update).split(' ')[0]}_{update.kb.split(',')[0]}"

    def action_export(self) -> None:
        if self.current is None:
            return
        path = Path(f"offsets_{self.stem(self.current)}.json")
        data = browse.update_as_dict(self.cfg, self.db, self.current)
        try:
            path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        except OSError as exc:
            self.say(f"Export failed: {exc}", "error")
            return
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

    def _log(self, text: str) -> None:
        # A step explains itself over several lines: its first one is what it is doing.
        self.call_from_thread(self.say, (text.strip().splitlines() or [""])[0], "busy")

    @work(thread=True)
    def _pull(self, update: browse.Update, with_pdb: bool) -> None:
        db = DB(self.cfg.db_path)
        kind = "ok"
        try:
            out = Path("pulled") / self.stem(update)
            problems: list[str] = []
            files = browse.pull(self.cfg, db, update, out, with_pdb=with_pdb, problems=problems)
            message = f"{len(files)} files in {out}/"
            if problems:
                message += f"; not downloaded: {'; '.join(problems)}"
                kind = "ok" if files else "error"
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
