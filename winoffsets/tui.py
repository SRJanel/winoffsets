"""The TUI: a searchable list of updates and the offsets of the selected one."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import DataTable, Footer, Input, Static

from . import browse, sync
from .config import Config
from .db import DB


class Tui(App):
    TITLE = "winoffsets"
    CSS = """
    #stats { height: auto; padding: 0 1; color: $text-muted; }
    #panes { height: 1fr; }
    #updates { width: 78; }
    #offsets { width: 1fr; border-left: solid $panel; }
    #panes.stacked { layout: vertical; }
    #panes.stacked #updates { width: 1fr; height: 2fr; }
    #panes.stacked #offsets { width: 1fr; height: 3fr; border-left: none; border-top: solid $panel; }
    #status { height: 1; padding: 0 1; color: $text-muted; }
    """
    BINDINGS = [
        Binding("/", "focus_search", "Search"),
        Binding("escape", "focus_list", "List", show=False),
        Binding("p", "pull(False)", "Pull binaries"),
        Binding("P", "pull(True)", "Pull + PDBs"),
        Binding("e", "export", "Export JSON"),
        Binding("r", "resolve", "Resolve this update"),
        Binding("U", "update", "Update everything"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, cfg: Config, db: DB) -> None:
        super().__init__()
        self.cfg, self.db = cfg, db
        self.all_updates: list[browse.Update] = []
        self.shown: dict[str, browse.Update] = {}
        self.current: browse.Update | None = None
        self.busy = False

    def compose(self) -> ComposeResult:
        yield Input(placeholder="Search: KB number, build.UBR, Windows version, date...",
                    id="search")
        yield Static(id="stats")
        with Horizontal(id="panes"):
            yield DataTable(id="updates", cursor_type="row", zebra_stripes=True)
            yield DataTable(id="offsets", cursor_type="row")
        yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#updates", DataTable).add_columns("Build", "Released", "KB", "Windows")
        self.reload()
        self.query_one("#updates").focus()

    def on_resize(self, event) -> None:
        # Side by side needs about 170 columns; below that the two lists are stacked.
        self.query_one("#panes").set_class(event.size.width < 170, "stacked")

    def reload(self) -> None:
        self.all_updates = browse.list_updates(self.cfg, self.db)
        self.query_one("#stats", Static).update(browse.stats(self.cfg, self.db))
        self.filter(self.query_one("#search", Input).value)

    def filter(self, text: str) -> None:
        table = self.query_one("#updates", DataTable)
        keep = str(self.current.id) if self.current else None
        table.clear()
        matches = browse.search(self.all_updates, text)
        self.shown = {str(u.id): u for u in matches}
        for u in matches:
            table.add_row(u.build, u.released, u.kb, u.edition, key=str(u.id))
        if keep in self.shown:  # stay on the same update after a reload
            table.move_cursor(row=list(self.shown).index(keep))
        if not matches:
            self.current = None
            self.query_one("#offsets", DataTable).clear()
        self.status(f"{len(matches)} of {len(self.all_updates)} updates")

    def status(self, text: str) -> None:
        self.query_one("#status", Static).update(text)

    def on_input_changed(self, event: Input.Changed) -> None:
        self.filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.action_focus_list()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "updates" or event.row_key is None:
            return
        self.current = self.shown.get(str(event.row_key.value))
        table = self.query_one("#offsets", DataTable)
        table.clear(columns=True)  # columns too: their width follows what is shown
        table.add_columns("Offset", "Value", "Source")
        if self.current is None:
            return
        same = browse.builds(self.cfg, self.current)
        self.status(f"{len(self.shown)} of {len(self.all_updates)} updates" + (
            f"  |  same update and files: {', '.join(same)}" if len(same) > 1 else ""))
        for view in browse.details(self.cfg, self.db, self.current):
            note = f"not in this update; file from {view.carried_from}" if view.carried_from else ""
            if view.state != "ok":
                note = {"new": "not resolved yet (press r)"}.get(
                    view.state, view.detail or view.state)
            elif view.stale:
                note = "offsets.toml changed since; values may be incomplete (press r)"
            elif view.verified == 0:
                note = "; ".join(filter(None, [note, "read from a twin file (other version number)"]))
            table.add_row(Text.assemble((view.module, "bold"), "  ", view.version or ""), "", "")
            for line in textwrap.wrap(note, 56):  # long notes must not widen the column
                table.add_row(Text(f"  {line}", style="italic dim"), "", "")
            for o in view.offsets:
                source = "pattern" if o["source"] == "scan" else o["source"]
                if o["bits"]:
                    source += f", bits {o['bits']}"
                table.add_row(f"  {o['name']}", f"0x{o['value']:X}", source)

    def action_focus_search(self) -> None:
        self.query_one("#search").focus()

    def action_focus_list(self) -> None:
        self.query_one("#updates").focus()

    def action_export(self) -> None:
        if self.current is None:
            return
        path = Path(f"offsets_{self.current.build.split(' ')[0]}_{self.current.kb.split(',')[0]}.json")
        data = browse.update_as_dict(self.cfg, self.db, self.current)
        path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        self.status(f"Wrote {path}")

    def action_pull(self, with_pdb: bool) -> None:
        if self.current is not None and not self.busy:
            self.busy = True
            self.status(f"Downloading binaries for {self.current.build}...")
            self._pull(self.current, with_pdb)

    def action_resolve(self) -> None:
        if self.current is not None and not self.busy:
            self.busy = True
            self.status(f"Resolving {self.current.build}...")
            self._resolve(self.current)

    def action_update(self) -> None:
        if not self.busy:
            self.busy = True
            self.status("Checking for new updates...")
            self._update()

    # Workers use their own DB connection: SQLite connections are per-thread.

    @work(thread=True)
    def _pull(self, update: browse.Update, with_pdb: bool) -> None:
        db = DB(self.cfg.db_path)
        try:
            out = Path("pulled") / f"{update.build.split(' ')[0]}_{update.kb.split(',')[0]}"
            files = browse.pull(self.cfg, db, update, out, with_pdb=with_pdb)
            message = f"{len(files)} files in {out}/"
        except Exception as exc:
            message = f"Pull failed: {exc}"
        finally:
            db.close()
        self.call_from_thread(self._done, message, False)

    @work(thread=True)
    def _update(self) -> None:
        db = DB(self.cfg.db_path)
        log = lambda line: self.call_from_thread(self.status, line.strip())  # noqa: E731
        try:
            tally = sync.everything(self.cfg, db, log=log)
            message = f"Up to date ({sum(tally.values())} binaries resolved)"
        except Exception as exc:
            message = f"Update failed: {exc}"
        finally:
            db.close()
        self.call_from_thread(self._done, message, True)

    @work(thread=True)
    def _resolve(self, update: browse.Update) -> None:
        db = DB(self.cfg.db_path)
        log = lambda line: self.call_from_thread(self.status, line.strip())  # noqa: E731
        try:
            pick = lambda updates: [u for u in updates if u.id == update.id]  # noqa: E731
            _, tally = sync.some(self.cfg, db, pick, refresh_index=False, log=log)
            message = f"{update.build}: {sum(tally.values())} binaries resolved"
        except Exception as exc:
            message = f"Resolve failed: {exc}"
        finally:
            db.close()
        self.call_from_thread(self._done, message, True)

    def _done(self, message: str, reload: bool) -> None:
        self.busy = False
        if reload:
            self.reload()
        self.status(message)


def run(cfg: Config, db: DB) -> None:
    Tui(cfg, db).run()
