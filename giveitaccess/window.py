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
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from giveitaccess.client import call  # noqa: E402

DURATIONS = [("30 minutes", 30), ("1 hour", 60), ("4 hours", 240), ("8 hours", 480)]
PAGES = (("requests", "Requests", "dialog-question-symbolic"), ("grants", "Grants", "preferences-system-time-symbolic"),
         ("secrets", "Secrets", "dialog-password-symbolic"), ("actions", "Actions", "view-list-bullet-symbolic"),
         ("audit", "Audit", "view-list-symbolic"))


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

        group = self._group("secrets", "Secrets", f"Stored with {data['secret_backend']}. "
                            "A value can be replaced or removed. It is never shown.")
        for secret in data["secrets"]:
            state = f"set {secret['age_days']} days ago" if secret["set"] else "not set"
            row = Adw.PasswordEntryRow(title=f"{secret['name']} · {state} · used by {', '.join(secret['used_by'])}")
            row.set_show_apply_button(True)
            row.connect("apply", lambda r, s=secret: (self.admin("secret_set", name=s["name"], value=r.get_text()),
                                                      self.reload()))
            if secret["set"]:
                row.add_suffix(self._button("Remove", lambda s=secret: self.admin("secret_delete", name=s["name"]),
                                            "destructive-action"))
            group.add(row)
        if not data["secrets"]:
            group.add(Adw.ActionRow(title="No action uses a secret"))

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
    app = Adw.Application(application_id="io.github.giveitaccess.Window")

    def activate(application: Adw.Application) -> None:
        window = Window(application)
        if not window.reload():   # no authentication, no window
            print("Authentication failed, or the broker is not running.", file=sys.stderr)
            application.quit()
            return
        window.present()

    app.connect("activate", activate)
    return app.run(None)


if __name__ == "__main__":
    raise SystemExit(main())
