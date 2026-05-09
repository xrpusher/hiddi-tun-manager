from __future__ import annotations

from pathlib import Path
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMenu, QSystemTrayIcon

# This mixin expects self.lifecycle, self.GLOBAL_CONFIG, self.GEO_CONFIG and self.log/show methods.

def create_tray_menu(self) -> None:
    self.tray_menu = QMenu(self)

    self.act_connect_global = QAction("Подключить Global VPN", self)
    self.act_connect_geo = QAction("Подключить Geo RU Direct", self)
    self.act_disconnect = QAction("Отключиться", self)
    self.act_status = QAction("Статус", self)
    self.act_show = QAction("Открыть окно", self)
    self.act_exit = QAction("Выход", self)

    self.act_connect_global.triggered.connect(lambda: self.on_tray_connect_global())
    self.act_connect_geo.triggered.connect(lambda: self.on_tray_connect_geo())
    self.act_disconnect.triggered.connect(lambda: self.on_tray_disconnect())
    self.act_status.triggered.connect(lambda: self.on_tray_status())
    self.act_show.triggered.connect(lambda: self.showNormal())
    self.act_exit.triggered.connect(lambda: self.on_tray_exit())

    self.tray_menu.addAction(self.act_connect_global)
    self.tray_menu.addAction(self.act_connect_geo)
    self.tray_menu.addSeparator()
    self.tray_menu.addAction(self.act_disconnect)
    self.tray_menu.addSeparator()
    self.tray_menu.addAction(self.act_status)
    self.tray_menu.addAction(self.act_show)
    self.tray_menu.addSeparator()
    self.tray_menu.addAction(self.act_exit)

    if not getattr(self, "tray_icon", None):
        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setIcon(self.windowIcon())
    self.tray_icon.setContextMenu(self.tray_menu)
    self.tray_icon.show()
    self.update_tray_menu_state()


def update_tray_menu_state(self) -> None:
    state = getattr(getattr(self, "lifecycle", None), "state", None)
    state_value = getattr(state, "value", str(state or "Idle"))
    busy = state_value in {"Connecting", "Disconnecting"}
    connected = state_value == "Connected"
    idle_or_error = state_value in {"Idle", "Error", "None"}

    self.act_connect_global.setEnabled(idle_or_error)
    self.act_connect_geo.setEnabled(idle_or_error)
    self.act_disconnect.setEnabled(connected)
    self.act_status.setEnabled(True)
    self.act_show.setEnabled(True)
    self.act_exit.setEnabled(not busy)

    self.act_connect_global.setCheckable(True)
    self.act_connect_geo.setCheckable(True)
    current = getattr(getattr(self, "lifecycle", None), "current_profile", None)
    self.act_connect_global.setChecked(bool(current and "global" in Path(current).name.lower()))
    self.act_connect_geo.setChecked(bool(current and "geo" in Path(current).name.lower()))


def tray_message(self, title: str, text: str) -> None:
    if getattr(self, "tray_icon", None):
        self.tray_icon.showMessage(title, text, QSystemTrayIcon.MessageIcon.Information, 5000)


def on_tray_connect_global(self) -> None:
    self.start_profile_clicked(Path(self.GLOBAL_CONFIG), "Global VPN")
    self.tray_message("Hiddify TUN Manager", "Подключение Global VPN...")
    self.update_tray_menu_state()


def on_tray_connect_geo(self) -> None:
    self.start_profile_clicked(Path(self.GEO_CONFIG), "Geo RU Direct")
    self.tray_message("Hiddify TUN Manager", "Подключение Geo RU Direct...")
    self.update_tray_menu_state()


def on_tray_disconnect(self) -> None:
    self.lifecycle.disconnect()
    self.tray_message("Hiddify TUN Manager", "Отключение...")
    self.update_tray_menu_state()


def on_tray_status(self) -> None:
    try:
        self.refresh_status()
    except Exception as exc:
        self.log(f"Status error: {exc}")
    self.showNormal()


def on_tray_exit(self) -> None:
    # Exit should not implicitly kill VPN unless your product decision says so.
    self.close()
