"""StatusNotifierItem tray icon for the GiveItAccess window.

Uses Gio.DBus directly so it works with GTK 4 without extra packages.
If the desktop has no StatusNotifierWatcher, registration is skipped quietly.
"""

from __future__ import annotations

from typing import Callable

from gi.repository import Gio, GLib

SNI_INTERFACE = "org.kde.StatusNotifierItem"
SNI_PATH = "/StatusNotifierItem"
WATCHER_BUS = "org.kde.StatusNotifierWatcher"
WATCHER_PATH = "/StatusNotifierWatcher"
WATCHER_INTERFACE = "org.kde.StatusNotifierWatcher"

SNI_XML = f"""
<node>
  <interface name="{SNI_INTERFACE}">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
    <signal name="NewIcon"/>
    <signal name="NewToolTip"/>
  </interface>
</node>
"""


class TrayIcon:
    """Registers a top-bar StatusNotifierItem while the window is open."""

    def __init__(self, on_activate: Callable[[], None], *, item_id: str = "giveitaccess",
                 title: str = "GiveItAccess", icon_name: str = "dialog-password") -> None:
        self.on_activate = on_activate
        self.item_id = item_id
        self.title = title
        self.icon_name = icon_name
        self.connection: Gio.DBusConnection | None = None
        self.registration_id = 0
        self.bus_name = ""

    def start(self) -> bool:
        if self.registration_id:
            return True
        try:
            self.connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            node = Gio.DBusNodeInfo.new_for_xml(SNI_XML)
            iface = node.lookup_interface(SNI_INTERFACE)
            self.registration_id = self.connection.register_object(
                SNI_PATH, iface, self._on_method, self._on_get_property, None
            )
            self.bus_name = self.connection.get_unique_name()
            self.connection.call(
                WATCHER_BUS, WATCHER_PATH, WATCHER_INTERFACE,
                "RegisterStatusNotifierItem",
                GLib.Variant("(s)", (self.bus_name,)),
                None, Gio.DBusCallFlags.NONE, -1, None, None, None,
            )
            return True
        except GLib.Error:
            self.stop()
            return False

    def stop(self) -> None:
        if self.connection and self.registration_id:
            self.connection.unregister_object(self.registration_id)
        self.registration_id = 0
        self.connection = None
        self.bus_name = ""

    def _on_method(self, _conn, _sender, _path, _iface, method, _params, invocation) -> None:
        if method in ("Activate", "SecondaryActivate", "ContextMenu"):
            GLib.idle_add(self._activate)
        invocation.return_value(None)

    def _activate(self) -> bool:
        self.on_activate()
        return False

    def _on_get_property(self, _conn, _sender, _path, _iface, prop) -> GLib.Variant | None:
        values = {
            "Category": GLib.Variant("s", "ApplicationStatus"),
            "Id": GLib.Variant("s", self.item_id),
            "Title": GLib.Variant("s", self.title),
            "Status": GLib.Variant("s", "Active"),
            "IconName": GLib.Variant("s", self.icon_name),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", (self.icon_name, [], self.title, "Open GiveItAccess")),
            "ItemIsMenu": GLib.Variant("b", False),
        }
        return values.get(prop)
