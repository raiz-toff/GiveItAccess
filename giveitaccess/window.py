"""The GiveItAccess window: approve requests, give grants, set secrets.

It is an ordinary window, not a root program. It shows nothing until the
broker authenticates this process with polkit. A secret can be set or
removed here. It can never be displayed.
"""

from __future__ import annotations

import json
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from giveitaccess.client import call  # noqa: E402
from giveitaccess.tray import TrayIcon  # noqa: E402

DURATIONS = [("30 minutes", 30), ("1 hour", 60), ("4 hours", 240), ("8 hours", 480)]
PAGES = (("requests", "Requests", "dialog-question-symbolic"), ("grants", "Grants", "preferences-system-time-symbolic"),
         ("secrets", "Secrets", "dialog-password-symbolic"), ("actions", "Actions", "view-list-bullet-symbolic"),
         ("audit", "Audit", "view-list-symbolic"))

LIGHT_COLORS = """
@define-color gia_bg #f8f8f6;
@define-color gia_fg #09090b;
@define-color gia_card #efefec;
@define-color gia_card_fg #09090b;
@define-color gia_muted_fg #71717a;
@define-color gia_card_muted_fg #5f6369;
@define-color gia_popover #ffffff;
@define-color gia_border #e2e2de;
@define-color gia_input #cdcdc8;
@define-color gia_primary #0a71b1;
@define-color gia_primary_fg #ffffff;
@define-color gia_secondary #d1f2f8;
@define-color gia_secondary_fg #01434c;
@define-color gia_accent #f2af54;
@define-color gia_accent_fg #1c0e00;
@define-color gia_destructive #fc7145;
@define-color gia_destructive_fg #260500;
@define-color gia_ring #348dcf;
@define-color gia_selection #fece92;
@define-color gia_selection_fg #051220;
@define-color gia_hover rgba(9, 9, 11, 0.08);
@define-color gia_pressed rgba(9, 9, 11, 0.10);
@define-color gia_shadow rgba(9, 9, 11, 0.08);
"""

DARK_COLORS = """
@define-color gia_bg #09090b;
@define-color gia_fg #fafafa;
@define-color gia_card #18181b;
@define-color gia_card_fg #fafafa;
@define-color gia_muted_fg #8e8e98;
@define-color gia_card_muted_fg #8e8e98;
@define-color gia_popover #18181b;
@define-color gia_border #27272a;
@define-color gia_input #3f3f46;
@define-color gia_primary #58a9e9;
@define-color gia_primary_fg #001324;
@define-color gia_secondary #01434c;
@define-color gia_secondary_fg #d1f2f8;
@define-color gia_accent #f2af54;
@define-color gia_accent_fg #1c0e00;
@define-color gia_destructive #fc7145;
@define-color gia_destructive_fg #260500;
@define-color gia_ring #58a9e9;
@define-color gia_selection #fece92;
@define-color gia_selection_fg #051220;
@define-color gia_hover rgba(250, 250, 250, 0.08);
@define-color gia_pressed rgba(250, 250, 250, 0.10);
@define-color gia_shadow rgba(0, 0, 0, 0.40);
"""

BASE_CSS = """
window,
.background {
    background-color: @gia_bg;
    color: @gia_fg;
    font-family: "Figtree", system-ui, sans-serif;
}

headerbar {
    background-color: @gia_bg;
    color: @gia_fg;
    border-bottom: 1px solid @gia_border;
    box-shadow: none;
}

viewswitcher button {
    border-radius: 9999px;
    font-weight: 600;
    font-size: 14px;
}

viewswitcher button:checked {
    background-color: @gia_card;
    color: @gia_fg;
}

preferencesgroup > box > box.header > label.title {
    font-weight: 600;
    font-size: 14px;
    color: @gia_fg;
}

preferencesgroup > box > box.header > label.description {
    color: @gia_muted_fg;
    font-size: 12px;
}

list.boxed-list {
    background-color: @gia_card;
    color: @gia_card_fg;
    border: 1px solid @gia_border;
    border-radius: 12px;
    box-shadow: none;
}

list.boxed-list > row {
    background-color: transparent;
    color: @gia_card_fg;
    border-bottom: 1px solid @gia_border;
}

list.boxed-list > row:last-child {
    border-bottom: none;
}

list.boxed-list > row:hover {
    background-color: @gia_hover;
}

list.boxed-list > row label.subtitle {
    color: @gia_card_muted_fg;
    font-size: 12px;
}

button {
    border-radius: 9999px;
    font-size: 14px;
    font-weight: 700;
    box-shadow: none;
    transition: background-color 150ms cubic-bezier(0.2, 0, 0, 1);
}

button.flat {
    font-weight: 600;
}

button.suggested-action {
    background-color: @gia_primary;
    color: @gia_primary_fg;
}

button.destructive-action {
    background-color: @gia_destructive;
    color: @gia_destructive_fg;
}

button:focus-visible,
row:focus-visible,
entry:focus-visible {
    outline: 2px solid @gia_ring;
    outline-offset: 2px;
}

popover > contents {
    background-color: @gia_popover;
    color: @gia_fg;
    border: 1px solid @gia_border;
    border-radius: 12px;
    box-shadow: 0 4px 8px @gia_shadow;
}

toast {
    background-color: @gia_popover;
    color: @gia_fg;
    border: 1px solid @gia_border;
    border-radius: 9999px;
    box-shadow: 0 4px 8px @gia_shadow;
}

selection {
    background-color: @gia_selection;
    color: @gia_selection_fg;
}
"""


def _install_theme() -> None:
    display = Gdk.Display.get_default()
    if display is None:
        return
    provider = Gtk.CssProvider()
    style = Adw.StyleManager.get_default()

    def apply(*_args) -> None:
        palette = DARK_COLORS if style.get_dark() else LIGHT_COLORS
        provider.load_from_string(palette + BASE_CSS)

    apply()
    style.connect("notify::dark", apply)
    Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def esc(text: object) -> str:
    return GLib.markup_escape_text(str(text))


class Window(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app, title="GiveItAccess", default_width=780, default_height=660)
        self.stack = Adw.ViewStack()
        header = Adw.HeaderBar(title_widget=Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE))
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda *_: self.reload())
        header.pack_start(refresh)
        self.toasts = Adw.ToastOverlay(child=self.stack, vexpand=True)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        box.append(header)
        box.append(self.toasts)
        self.set_content(box)
        self.pages, self.groups = {}, {}
        for key, title, icon in PAGES:
            self.pages[key] = Adw.PreferencesPage()
            self.stack.add_titled_with_icon(self.pages[key], key, title, icon)
        GLib.timeout_add_seconds(5, self._tick)

    def admin(self, op: str, **fields):
        try:
            answer = call({"op": f"admin.{op}", **fields})
        except (OSError, json.JSONDecodeError) as err:
            answer = {"ok": False, "error": f"cannot reach the broker: {err}"}
        if not answer.get("ok"):
            self.toasts.add_toast(Adw.Toast(title=answer.get("error", "failed")))
        return answer

    def _clear_page(self, page: str) -> None:
        for key in [k for k in self.groups if k[0] == page]:
            self.pages[page].remove(self.groups.pop(key))

    def _group(self, page: str, title: str, description: str = "") -> Adw.PreferencesGroup:
        old = self.groups.get((page, title))
        if old is not None:
            self.pages[page].remove(old)
        group = Adw.PreferencesGroup(title=title, description=description)
        self.groups[(page, title)] = group
        self.pages[page].add(group)
        return group

    def _button(self, label: str, handler, style: str | None = None) -> Gtk.Button:
        button = Gtk.Button(label=label, valign=Gtk.Align.CENTER)
        if style:
            button.add_css_class(style)
        button.connect("clicked", lambda *_: (handler(), self.reload()))
        return button

    def _tick(self) -> bool:
        if self.stack.get_visible_child_name() == "requests":
            self.reload()
        return True

    def reload(self) -> bool:
        data = self.admin("overview")
        if not data.get("ok"):
            return False

        group = self._group("requests", "Waiting for you", "Each request runs exactly as shown, one time.")
        for item in data["requests"]:
            row = Adw.ActionRow(title=esc(item["summary"]), title_lines=5, subtitle=esc(
                f"{item['reason'] or 'no reason given'} · {item['caller']['exe']} · {item['minutes_left']} min left"))
            row.add_suffix(self._button("Deny", lambda i=item: self.admin("decide", id=i["id"], approve=False)))
            row.add_suffix(self._button("Approve", lambda i=item: self.admin("decide", id=i["id"], approve=True),
                                        "suggested-action"))
            group.add(row)
        if not data["requests"]:
            group.add(Adw.ActionRow(title="Nothing is waiting"))

        group = self._group("grants", "Active grants", "While a grant is active, matching write actions run at once.")
        for grant in data["grants"]:
            row = Adw.ActionRow(title=esc(f"{', '.join(grant['actions'])} on {', '.join(grant['targets'])}"),
                                subtitle=esc(f"{grant['minutes_left']} min left · {grant['note']}"))
            row.add_suffix(self._button("Revoke", lambda g=grant: self.admin("revoke", id=g["id"]),
                                        "destructive-action"))
            group.add(row)
        if not data["grants"]:
            group.add(Adw.ActionRow(title="No active grant"))
        group = self._group("grants", "New grant")
        actions = Adw.EntryRow(title="Actions, for example deploy.* (space between items)")
        targets = Adw.EntryRow(title="Targets, or * for all")
        targets.set_text("*")
        note = Adw.EntryRow(title="Note")
        duration = Adw.ComboRow(title="Duration", model=Gtk.StringList.new([d[0] for d in DURATIONS]))
        duration.set_selected(1)
        for row in (actions, targets, duration, note):
            group.add(row)
        create = Adw.ActionRow()
        create.add_suffix(self._button("Create grant", lambda: self.admin(
            "grant", actions=actions.get_text().split(), targets=targets.get_text().split(),
            minutes=DURATIONS[duration.get_selected()][1], note=note.get_text()), "suggested-action"))
        group.add(create)

        self._clear_page("secrets")
        grouped: dict[tuple[str, ...], list[tuple[bool, dict]]] = {}
        for item in data.get("plain", []):
            grouped.setdefault(tuple(item["used_by"]), []).append((True, item))
        for item in data["secrets"]:
            grouped.setdefault(tuple(item["used_by"]), []).append((False, item))
        info = (f"Stored with {data['secret_backend']}. "
                "Secrets can be replaced or removed and are never shown. Plain values can be read back.")
        if not grouped:
            group = self._group("secrets", "Secrets", info)
            group.add(Adw.ActionRow(title="No action uses a secret or plain value"))
        for index, used_by in enumerate(sorted(grouped)):
            group = self._group("secrets", ", ".join(used_by), info if index == 0 else "")
            items = sorted(grouped[used_by], key=lambda pair: (0 if pair[0] else 1, pair[1]["name"]))
            for is_plain, item in items:
                state = f"set {item['age_days']} days ago" if item["set"] else "not set"
                title = f"{item['label']} ({item['name']})" if item.get("label") else item["name"]
                if is_plain:
                    row = Adw.EntryRow(title=f"{title} · {state}")
                    if item["set"]:
                        row.set_text(item.get("value", ""))
                else:
                    row = Adw.PasswordEntryRow(title=f"{title} · {state}")
                row.set_show_apply_button(True)
                row.connect("apply", lambda r, s=item: (self.admin("secret_set", name=s["name"], value=r.get_text()),
                                                          self.reload()))
                if item["set"]:
                    row.add_suffix(self._button("Remove", lambda s=item: self.admin("secret_delete", name=s["name"]),
                                                "destructive-action"))
                group.add(row)

        note = data["actions_error"] or "From the action file. Only root can change it."
        group = self._group("actions", "Actions", note)
        for name, action in sorted(data["actions"].items()):
            group.add(Adw.ActionRow(title=esc(f"{name}  ({action['access']})"), subtitle=esc(
                f"{action['about']}  {' '.join(f'{k}=/{v}/' for k, v in action['params'].items())}")))

        group = self._group("audit", "Last events")
        for line in reversed(data["audit"]):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            extra = {k: v for k, v in event.items() if k not in ("time", "event", "caller")}
            group.add(Adw.ActionRow(title=esc(f"{event['time']}  {event['event']}"),
                                    subtitle=esc(json.dumps(extra)[:300])))
        return True


def main() -> int:
    app = Adw.Application(application_id="io.github.giveitaccess.Window",
                          flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
    valid_pages = {key for key, _title, _icon in PAGES}
    window: Window | None = None
    tray: TrayIcon | None = None

    def show_window(page: str | None = None) -> None:
        nonlocal window, tray
        if window is None:
            _install_theme()
            window = Window(app)
            if not window.reload():   # no authentication, no window
                print("Authentication failed, or the broker is not running.", file=sys.stderr)
                window = None
                app.quit()
                return
            tray = TrayIcon(on_activate=window.present)
            tray.start()
        else:
            window.reload()
        if page in valid_pages:
            window.stack.set_visible_child_name(page)
        window.present()

    def on_command_line(_application: Adw.Application, cmdline: Gio.ApplicationCommandLine) -> int:
        page: str | None = None
        for arg in cmdline.get_arguments()[1:]:
            if arg.startswith("--page="):
                page = arg.split("=", 1)[1]
        show_window(page)
        return 0

    def shutdown(_application: Adw.Application) -> None:
        if tray is not None:
            tray.stop()

    app.connect("activate", lambda _a: show_window())
    app.connect("command-line", on_command_line)
    app.connect("shutdown", shutdown)
    return app.run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
