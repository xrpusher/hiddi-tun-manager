from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Callable

from elevation import (
    TASK_NAME_DEFAULT,
    create_or_update_elevated_task_once,
    fallback_runas,
    run_elevated_task_only,
    scheduled_task_is_current,
    write_core_request,
)
from validator_sm import get_public_ip, validate_vpn_state_machine, VpnValidationResult


class VpnState(StrEnum):
    IDLE = "Idle"
    CONNECTING = "Connecting"
    CONNECTED = "Connected"
    DISCONNECTING = "Disconnecting"
    ERROR = "Error"


@dataclass(slots=True)
class VpnPaths:
    manager_data: Path
    runtime_dir: Path
    cli_path: Path
    scripts_dir: Path

    @property
    def logs_dir(self) -> Path:
        return self.manager_data / "logs"

    @property
    def control_dir(self) -> Path:
        return self.manager_data / "control"

    @property
    def request_path(self) -> Path:
        return self.control_dir / "core_request.json"

    @property
    def pid_file(self) -> Path:
        return self.logs_dir / "hiddifycli.pid"

    @property
    def state_file(self) -> Path:
        return self.logs_dir / "core_state.json"

    @property
    def core_runner(self) -> Path:
        return self.scripts_dir / "core_task_runner.ps1"


class VpnLifecycleController:
    def __init__(
        self,
        *,
        paths: VpnPaths,
        log: Callable[[str], None],
        set_ui_state: Callable[[VpnState, str], None],
        on_validation: Callable[[VpnValidationResult], None],
        task_name: str = TASK_NAME_DEFAULT,
        use_scheduled_task: bool = True,
    ) -> None:
        self.paths = paths
        self.log = log
        self.set_ui_state = set_ui_state
        self.on_validation = on_validation
        self.task_name = task_name
        self.use_scheduled_task = use_scheduled_task

        self.state = VpnState.IDLE
        self.current_profile: Path | None = None
        self.current_profile_title = ""
        self.start_id = 0
        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._worker: threading.Thread | None = None

        self.paths.logs_dir.mkdir(parents=True, exist_ok=True)
        self.paths.control_dir.mkdir(parents=True, exist_ok=True)

    def is_stale(self, start_id: int) -> bool:
        return start_id != self.start_id

    def _set_state(self, state: VpnState, message: str) -> None:
        self.state = state
        self.set_ui_state(state, message)

    def connect(self, profile_path: Path, title: str = "") -> None:
        profile_path = profile_path.resolve()
        with self._lock:
            if self.state in {VpnState.CONNECTING, VpnState.DISCONNECTING}:
                self.log("Подключение/отключение уже выполняется. Повторная команда игнорируется.")
                return
            if self.state == VpnState.CONNECTED and self.current_profile == profile_path:
                self.log(f"VPN уже включён: {self.current_profile_title or profile_path.name}")
                return
            if self.state == VpnState.CONNECTED and self.current_profile != profile_path:
                self.restart(profile_path, title)
                return

            self.start_id += 1
            start_id = self.start_id
            self._cancel_event.set()
            self._cancel_event = threading.Event()
            self._set_state(VpnState.CONNECTING, "Подключение...")

            self._worker = threading.Thread(
                target=self._connect_worker,
                args=(start_id, profile_path, title or profile_path.stem),
                daemon=True,
                name=f"vpn-connect-{start_id}",
            )
            self._worker.start()

    def restart(self, profile_path: Path, title: str = "") -> None:
        with self._lock:
            if self.state in {VpnState.CONNECTING, VpnState.DISCONNECTING}:
                self.log("Restart уже выполняется или заблокирован текущей операцией.")
                return
        self.disconnect(blocking=True)
        self.connect(profile_path, title)

    def disconnect(self, *, blocking: bool = False) -> None:
        with self._lock:
            if self.state in {VpnState.DISCONNECTING, VpnState.CONNECTING}:
                self.log("Операция уже выполняется.")
                return
            self.start_id += 1
            start_id = self.start_id
            self._cancel_event.set()
            self._set_state(VpnState.DISCONNECTING, "Отключение...")

            worker = threading.Thread(
                target=self._disconnect_worker,
                args=(start_id,),
                daemon=True,
                name=f"vpn-disconnect-{start_id}",
            )
            self._worker = worker
            worker.start()

        if blocking:
            worker.join(timeout=180)

    def task_is_ready(self) -> bool:
        return scheduled_task_is_current(
            task_name=self.task_name,
            runner_script=self.paths.core_runner,
            request_path=self.paths.request_path,
        )

    def install_no_uac_mode_once(self, *, force_update: bool = False) -> None:
        installed = create_or_update_elevated_task_once(
            task_name=self.task_name,
            runner_script=self.paths.core_runner,
            request_path=self.paths.request_path,
            force_update=force_update,
        )
        if installed:
            self.log("No-UAC режим включён: Scheduled Task создана/обновлена.")
        else:
            self.log("No-UAC режим уже включён: Scheduled Task актуальна.")

    def _run_request(self) -> None:
        if self.use_scheduled_task:
            try:
                if not self.task_is_ready():
                    self.log("No-UAC Scheduled Task отсутствует или указывает на старый путь. Создаю/обновляю один раз.")
                    self.install_no_uac_mode_once(force_update=True)
                run_elevated_task_only(
                    task_name=self.task_name,
                    runner_script=self.paths.core_runner,
                    request_path=self.paths.request_path,
                )
                return
            except Exception as exc:
                self.log(f"Scheduled Task недоступен, fallback на UAC: {exc}")
        fallback_runas(
            self.paths.core_runner,
            args=["-RequestPath", "'" + str(self.paths.request_path) + "'"],
            wait=False,
        )

    def _connect_worker(self, start_id: int, profile_path: Path, title: str) -> None:
        try:
            baseline_ip = get_public_ip(timeout=7)
            write_core_request(
                request_path=self.paths.request_path,
                action="start",
                runtime_dir=self.paths.runtime_dir,
                logs_dir=self.paths.logs_dir,
                pid_file=self.paths.pid_file,
                state_file=self.paths.state_file,
                start_id=start_id,
                cli_path=self.paths.cli_path,
                profile_path=profile_path,
            )
            self._run_request()
            self.log(f"Start #{start_id}: elevated core запрошен: {profile_path.name}")
            self.validate_async(start_id, baseline_ip, profile_path, title)
        except Exception as exc:
            if not self.is_stale(start_id):
                self._set_state(VpnState.ERROR, f"Ошибка: {exc}")

    def _disconnect_worker(self, start_id: int) -> None:
        try:
            write_core_request(
                request_path=self.paths.request_path,
                action="stop",
                runtime_dir=self.paths.runtime_dir,
                logs_dir=self.paths.logs_dir,
                pid_file=self.paths.pid_file,
                state_file=self.paths.state_file,
                start_id=start_id,
            )
            self._run_request()
            # Task runs asynchronously; allow PowerShell stop-and-wait to finish.
            for _ in range(30):
                if self.is_stale(start_id):
                    return
                time.sleep(0.5)
            if not self.is_stale(start_id):
                self.current_profile = None
                self.current_profile_title = ""
                self._set_state(VpnState.IDLE, "VPN выключен")
        except Exception as exc:
            if not self.is_stale(start_id):
                self._set_state(VpnState.ERROR, f"Ошибка отключения: {exc}")

    def validate_async(self, start_id: int, baseline_ip: str | None, profile_path: Path, title: str) -> None:
        def worker() -> None:
            result = validate_vpn_state_machine(
                start_id=start_id,
                current_start_id=lambda: self.start_id,
                baseline_ip=baseline_ip,
                logs_dir=self.paths.logs_dir,
                cancel_event=self._cancel_event,
                timeout_seconds=90,
            )
            if self.is_stale(start_id):
                self.log(f"Start #{start_id}: stale validation ignored")
                return
            self.on_validation(result)
            if result.ok:
                self.current_profile = profile_path
                self.current_profile_title = title
                label = "Global" if "global" in profile_path.name.lower() else "Geo RU Direct"
                self._set_state(VpnState.CONNECTED, f"VPN включён: {label}")
            else:
                self._set_state(VpnState.ERROR, result.reason)

        threading.Thread(target=worker, daemon=True, name=f"vpn-validate-{start_id}").start()
