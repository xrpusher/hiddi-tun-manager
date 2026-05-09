from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
import urllib.request
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Callable

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

class ValidationState(StrEnum):
    WAITING = "waiting"
    CONFIRMED_FULL = "confirmed_full"
    CONFIRMED_DEGRADED = "confirmed_degraded"
    FAILED = "failed"
    STALE = "stale"
    CANCELLED = "cancelled"

@dataclass(slots=True)
class VpnValidationResult:
    ok: bool
    state: ValidationState
    process_ok: bool
    adapter_ok: bool
    route_ok: bool
    dns_ok: bool
    youtube_dns_ok: bool
    ip_changed: bool
    public_ip_before: str | None
    public_ip_after: str | None
    reason: str


def run_ps_json(script: str, timeout: int = 12) -> Any:
    cp = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", f"{script} | ConvertTo-Json -Depth 8 -Compress"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    if cp.returncode != 0 or not cp.stdout.strip():
        return None
    try:
        return json.loads(cp.stdout)
    except json.JSONDecodeError:
        return None


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def get_public_ip(timeout: int = 7) -> str | None:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                value = r.read().decode("utf-8", errors="replace").strip()
                if value:
                    return value
        except Exception:
            continue
    return None


def resolve_host(host: str, timeout: float = 4.0) -> bool:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False
    finally:
        socket.setdefaulttimeout(old)


def collect_snapshot() -> dict[str, Any]:
    return run_ps_json(r"""
$processes = Get-Process -Name HiddifyCli -ErrorAction SilentlyContinue | Select-Object Id,ProcessName
$adapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.Name -match '^(tun0|sing-tun|sing|hiddify)' -or $_.InterfaceDescription -match '(sing|hiddify|wintun)') -and
        $_.Name -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect)' -and
        $_.InterfaceDescription -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect)'
    } | Select-Object Name,InterfaceDescription,ifIndex,Status
$routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') } |
    Sort-Object RouteMetric,InterfaceMetric |
    Select-Object DestinationPrefix,InterfaceIndex,InterfaceAlias,NextHop,RouteMetric,InterfaceMetric
[PSCustomObject]@{ processes=@($processes); adapters=@($adapters); routes=@($routes) }
""") or {"processes": [], "adapters": [], "routes": []}


def looks_tun(text: object) -> bool:
    value = str(text or "").lower()
    return any(x in value for x in ("tun0", "sing-tun", "sing", "hiddify", "wintun"))


def evaluate_adapter_route(snapshot: dict[str, Any]) -> tuple[bool, bool]:
    adapters = [x for x in as_list(snapshot.get("adapters")) if isinstance(x, dict)]
    routes = [x for x in as_list(snapshot.get("routes")) if isinstance(x, dict)]
    tun_indexes: set[int] = set()
    adapter_ok = False
    for adapter in adapters:
        if looks_tun(adapter.get("Name")) or looks_tun(adapter.get("InterfaceDescription")):
            adapter_ok = True
            try:
                tun_indexes.add(int(adapter.get("ifIndex")))
            except Exception:
                pass

    def route_is_tun(route: dict[str, Any] | None) -> bool:
        if not route:
            return False
        try:
            if int(route.get("InterfaceIndex")) in tun_indexes:
                return True
        except Exception:
            pass
        return looks_tun(route.get("InterfaceAlias"))

    by_prefix = {str(r.get("DestinationPrefix")): r for r in routes}
    route_ok = route_is_tun(by_prefix.get("0.0.0.0/0")) or (
        route_is_tun(by_prefix.get("0.0.0.0/1")) and route_is_tun(by_prefix.get("128.0.0.0/1"))
    )
    return adapter_ok, route_ok


def tail_logs(logs_dir: Path, max_bytes: int = 120_000) -> str:
    chunks: list[str] = []
    if not logs_dir.exists():
        return ""
    for path in sorted(logs_dir.glob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)[:10]:
        try:
            chunks.append(path.read_bytes()[-max_bytes:].decode("utf-8", errors="replace"))
        except OSError:
            pass
    return "\n".join(chunks)


def classify_failure(logs_dir: Path) -> str:
    text = tail_logs(logs_dir).lower()
    if "cannot create a file when that file already exists" in text:
        return "Ошибка: TUN занят старым процессом"
    if "access is denied" in text or "a required privilege is not held" in text or "permission denied" in text:
        return "Ошибка: UAC не подтверждён или нет elevated прав"
    if "data/clash.db" in text or "initialize cache-file" in text:
        return "Ошибка: неправильная WorkingDirectory для HiddifyCli"
    if "unknown load balance strategy" in text:
        return "Ошибка: не заполнена strategy у balancer"
    if "dns" in text and ("timeout" in text or "context deadline exceeded" in text):
        return "Ошибка: DNS timeout"
    return "Ошибка: причина не распознана по логам"


def validate_vpn_state_machine(
    *,
    start_id: int,
    current_start_id: Callable[[], int],
    baseline_ip: str | None,
    logs_dir: Path,
    cancel_event: threading.Event | None = None,
    timeout_seconds: int = 90,
    poll_interval_seconds: float = 2.0,
) -> VpnValidationResult:
    deadline = time.monotonic() + timeout_seconds
    best_process = best_adapter = best_route = best_dns = best_yt = False
    last_ip: str | None = None
    full_hits = degraded_hits = 0
    poll = 0

    while time.monotonic() < deadline:
        if cancel_event and cancel_event.is_set():
            return VpnValidationResult(False, ValidationState.CANCELLED, best_process, best_adapter, best_route, best_dns, best_yt, False, baseline_ip, last_ip, "Validation отменён")
        if start_id != current_start_id():
            return VpnValidationResult(False, ValidationState.STALE, best_process, best_adapter, best_route, best_dns, best_yt, False, baseline_ip, last_ip, "Stale validation ignored")

        snap = collect_snapshot()
        process_ok = bool(as_list(snap.get("processes")))
        adapter_ok, route_ok = evaluate_adapter_route(snap)
        dns_ok = resolve_host("cloudflare-dns.com")
        youtube_ok = resolve_host("youtube.com")
        if poll == 0 or poll % 4 == 0:
            ip = get_public_ip(timeout=6)
            if ip:
                last_ip = ip
        poll += 1

        ip_changed = bool(baseline_ip and last_ip and baseline_ip.strip() != last_ip.strip())
        best_process |= process_ok
        best_adapter |= adapter_ok
        best_route |= route_ok
        best_dns |= dns_ok
        best_yt |= youtube_ok

        full_now = process_ok and adapter_ok and route_ok and dns_ok and youtube_ok and (ip_changed or baseline_ip is None)
        degraded_now = process_ok and ip_changed and dns_ok and youtube_ok
        full_hits = full_hits + 1 if full_now else 0
        degraded_hits = degraded_hits + 1 if degraded_now else 0

        if full_hits >= 2:
            return VpnValidationResult(True, ValidationState.CONFIRMED_FULL, True, True, True, True, True, ip_changed, baseline_ip, last_ip, "VPN включён: полный TUN/route/DNS/IP check пройден")
        if degraded_hits >= 2:
            return VpnValidationResult(True, ValidationState.CONFIRMED_DEGRADED, True, best_adapter, best_route, True, True, True, baseline_ip, last_ip, "Работает, но route check нестабилен")

        time.sleep(poll_interval_seconds)

    ip_changed = bool(baseline_ip and last_ip and baseline_ip.strip() != last_ip.strip())
    if best_process and ip_changed and best_dns and best_yt:
        return VpnValidationResult(True, ValidationState.CONFIRMED_DEGRADED, best_process, best_adapter, best_route, best_dns, best_yt, True, baseline_ip, last_ip, "Работает, но adapter/route check нестабилен")

    return VpnValidationResult(False, ValidationState.FAILED, best_process, best_adapter, best_route, best_dns, best_yt, ip_changed, baseline_ip, last_ip, classify_failure(logs_dir))
