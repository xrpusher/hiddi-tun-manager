from __future__ import annotations

import ctypes
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

TASK_NAME_DEFAULT = r"HiddifyTunManager Core"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def ps_quote(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def run_hidden(args: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def run_hidden_utf8_powershell(command: str, *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    wrapped = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + command
    return run_hidden(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped],
        timeout=timeout,
    )


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fallback_runas(script_path: Path, *, args: list[str] | None = None, wait: bool = False) -> None:
    """Run PowerShell script through UAC. This is the fallback path."""
    script_path = script_path.resolve()
    arg_text = " ".join(args or [])
    ps_args = (
        f"-NoProfile -ExecutionPolicy Bypass -File {ps_quote(script_path)}"
        + (f" {arg_text}" if arg_text else "")
    )

    if wait:
        command = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            f"Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList {ps_quote(ps_args)}",
        ]
        cp = run_hidden(command, timeout=180)
        if cp.returncode != 0:
            raise PermissionError(cp.stderr or cp.stdout or "UAC runas failed")
        return

    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        "powershell.exe",
        ps_args,
        str(script_path.parent),
        0,
    )
    if rc <= 32:
        raise PermissionError(f"UAC не подтверждён или запуск отклонён. ShellExecuteW={rc}")


def scheduled_task_action_text(*, task_name: str = TASK_NAME_DEFAULT) -> str | None:
    command = rf"""
$TaskName = {ps_quote(task_name)}
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {{ exit 2 }}
$task.Actions |
    Select-Object Execute,Arguments |
    ConvertTo-Json -Compress
"""
    cp = run_hidden_utf8_powershell(command, timeout=20)
    if cp.returncode != 0:
        return None
    return cp.stdout.strip() or None


def scheduled_task_is_current(
    *,
    task_name: str = TASK_NAME_DEFAULT,
    runner_script: Path,
    request_path: Path,
) -> bool:
    action_text = scheduled_task_action_text(task_name=task_name)
    if not action_text:
        return False

    text = action_text.lower().replace("\\\\", "\\")
    runner = str(runner_script.resolve()).lower()
    request = str(request_path.resolve()).lower()
    return runner in text and request in text


def create_or_update_elevated_task(
    *,
    task_name: str = TASK_NAME_DEFAULT,
    runner_script: Path,
    request_path: Path,
) -> None:
    """Create/update an on-demand elevated Scheduled Task.

    schtasks.exe has no real /SC ONDEMAND value. The stable portable approach is:
    register a no-trigger task through the ScheduledTasks PowerShell module, then
    run it with schtasks /Run. Creation needs admin once; running usually does not.
    """
    runner_script = runner_script.resolve()
    request_path = request_path.resolve()
    if not runner_script.exists():
        raise FileNotFoundError(runner_script)

    command = rf"""
$ErrorActionPreference = 'Stop'
$TaskName = {ps_quote(task_name)}
$Runner = {ps_quote(runner_script)}
$Request = {ps_quote(request_path)}
$Action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $Runner + '" -RequestPath "' + $Request + '"')
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Principal $Principal -Settings $Settings -Force | Out-Null
"""
    cp = run_hidden(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
        timeout=60,
    )
    if cp.returncode == 0:
        return

    # If not elevated, write a temporary creator script and ask UAC once.
    creator = request_path.parent / "create_elevated_task.ps1"
    creator.parent.mkdir(parents=True, exist_ok=True)
    # Windows PowerShell 5 treats UTF-8 without BOM as ANSI for -File scripts,
    # which corrupts paths like "HiddifyTunApp — копия". Keep BOM here.
    creator.write_text(command, encoding="utf-8-sig")
    fallback_runas(creator, wait=True)


def create_or_update_elevated_task_once(
    *,
    task_name: str = TASK_NAME_DEFAULT,
    runner_script: Path,
    request_path: Path,
    force_update: bool = False,
) -> bool:
    """Install/update task only when it is missing or points to an old path."""
    runner_script = runner_script.resolve()
    request_path = request_path.resolve()
    if not force_update and scheduled_task_is_current(
        task_name=task_name,
        runner_script=runner_script,
        request_path=request_path,
    ):
        return False

    create_or_update_elevated_task(
        task_name=task_name,
        runner_script=runner_script,
        request_path=request_path,
    )
    return True


def run_elevated_task(*, task_name: str = TASK_NAME_DEFAULT) -> None:
    cp = run_hidden(["schtasks.exe", "/Run", "/TN", task_name], timeout=20)
    if cp.returncode != 0:
        raise RuntimeError(cp.stderr.strip() or cp.stdout.strip() or "schtasks /Run failed")


def run_elevated_task_only(
    *,
    task_name: str = TASK_NAME_DEFAULT,
    runner_script: Path | None = None,
    request_path: Path | None = None,
) -> None:
    """Run an existing task only. This function never creates or updates it."""
    if runner_script is not None and request_path is not None:
        if not scheduled_task_is_current(
            task_name=task_name,
            runner_script=runner_script,
            request_path=request_path,
        ):
            raise RuntimeError("Scheduled Task не найдена или указывает на старую папку приложения")
    run_elevated_task(task_name=task_name)


def delete_elevated_task(*, task_name: str = TASK_NAME_DEFAULT) -> None:
    cp = run_hidden(["schtasks.exe", "/Delete", "/TN", task_name, "/F"], timeout=20)
    if cp.returncode != 0 and "cannot find" not in (cp.stderr + cp.stdout).lower():
        raise RuntimeError(cp.stderr.strip() or cp.stdout.strip() or "schtasks /Delete failed")


def write_core_request(
    *,
    request_path: Path,
    action: str,
    runtime_dir: Path,
    logs_dir: Path,
    pid_file: Path,
    state_file: Path,
    start_id: int,
    cli_path: Path | None = None,
    profile_path: Path | None = None,
) -> None:
    request_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "action": action,
        "runtime_dir": str(runtime_dir.resolve()),
        "logs_dir": str(logs_dir.resolve()),
        "pid_file": str(pid_file.resolve()),
        "state_file": str(state_file.resolve()),
        "start_id": start_id,
    }
    if cli_path is not None:
        payload["cli_path"] = str(cli_path.resolve())
    if profile_path is not None:
        payload["profile_path"] = str(profile_path.resolve())

    tmp = request_path.with_suffix(request_path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(request_path)
