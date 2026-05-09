# -*- coding: utf-8 -*-
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import random
import socket
import ssl
import time
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Callable

try:
    from sticky_selector import normalize_selector_sticky, save_last_good_selector
    from tray_patch import (
        create_tray_menu,
        on_tray_connect_geo,
        on_tray_connect_global,
        on_tray_disconnect,
        on_tray_exit,
        on_tray_status,
        tray_message,
        update_tray_menu_state,
    )
    from vpn_lifecycle import VpnLifecycleController, VpnPaths, VpnState
except Exception:
    normalize_selector_sticky = None
    save_last_good_selector = None
    create_tray_menu = None
    on_tray_connect_geo = None
    on_tray_connect_global = None
    on_tray_disconnect = None
    on_tray_exit = None
    on_tray_status = None
    tray_message = None
    update_tray_menu_state = None
    VpnLifecycleController = None
    VpnPaths = None
    VpnState = None


ORIGINAL_PYC = "hiddify_tun_manager_original.pyc"
ORIGINAL_MODULE_NAME = "_hiddify_tun_manager_original"
RUNTIME_DIR_NAME = "HiddifyRuntime"
AUTOSTART_TASK_NAME = "HiddifyTunManager AutoStart"
STARTUP_UPDATE_DONE = "__HIDDIFY_TUN_STARTUP_UPDATE_DONE__"
STARTUP_UPDATE_DONE_AUTOSTART = "__HIDDIFY_TUN_STARTUP_UPDATE_DONE_AUTOSTART__"
GEO_RULESETS = {
    "geoip-ru": "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geoip-ru.srs",
    "geosite-ru": "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geosite-ru.srs",
}
TAILSCALE_BASE_ROUTE_EXCLUDES = [
    "100.64.0.0/10",
    "100.100.100.100/32",
    "fd7a:115c:a1e0::/48",
    "fd7a:115c:a1e0::53/128",
]
TAILSCALE_SKIP_ROUTE_PREFIXES = {
    "0.0.0.0/0",
    "::/0",
    "0.0.0.0/1",
    "128.0.0.0/1",
    "::/1",
    "8000::/1",
}


class DownloadError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class DownloadResult:
    path: Path
    fresh: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class RuleSetStatus:
    tag: str
    path: Path | None
    ready: bool
    fresh: bool
    error: str | None = None


class ValidationState(StrEnum):
    WAITING = "waiting"
    CONFIRMED_FULL = "confirmed_full"
    CONFIRMED_PROXY = "confirmed_proxy"
    FAILED = "failed"
    CANCELLED = "cancelled"
    STALE = "stale"


def resource_base() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def original_pyc_path() -> Path:
    candidates = [
        resource_base() / ORIGINAL_PYC,
        Path(__file__).resolve().parent / ORIGINAL_PYC,
    ]
    for path in candidates:
        if path.exists():
            return path
    raise FileNotFoundError(f"Cannot find bundled {ORIGINAL_PYC}")


def load_original_module():
    path = original_pyc_path()
    loader = importlib.machinery.SourcelessFileLoader(ORIGINAL_MODULE_NAME, str(path))
    spec = importlib.util.spec_from_loader(ORIGINAL_MODULE_NAME, loader)
    if spec is None:
        raise RuntimeError("Cannot create import spec for original Hiddify TUN manager")
    module = importlib.util.module_from_spec(spec)
    sys.modules[ORIGINAL_MODULE_NAME] = module
    loader.exec_module(module)
    return module


def _existing_cli(path: Path) -> Path | None:
    if path.is_file() and path.name.lower() == "hiddifycli.exe":
        return path

    candidate = path / "HiddifyCli.exe"
    if candidate.is_file():
        return candidate

    return None


def _stable_runtime_dir(module) -> Path:
    app_dir = Path(getattr(module, "APP_DIR", Path(sys.executable).resolve().parent))
    return app_dir / RUNTIME_DIR_NAME


def _runtime_source_candidates(module) -> list[Path]:
    exe_dir = Path(sys.executable).resolve().parent
    here = Path(__file__).resolve().parent
    candidates = [
        exe_dir / RUNTIME_DIR_NAME,
        here / RUNTIME_DIR_NAME,
        resource_base() / RUNTIME_DIR_NAME,
        Path(getattr(sys, "_MEIPASS", here)) / RUNTIME_DIR_NAME,
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Hiddify",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Hiddify",
    ]
    try:
        candidates.append(Path(getattr(module, "APP_DIR")) / RUNTIME_DIR_NAME)
    except Exception:
        pass
    return candidates


def ensure_portable_hiddify_runtime(module) -> Path | None:
    """Copy bundled Hiddify files to a stable writable folder.

    PyInstaller onefile extracts resources to a temporary directory. A VPN core can
    keep running after the GUI exits, so HiddifyCli must not run from that temp dir.
    """
    stable_dir = _stable_runtime_dir(module)
    stable_cli = _existing_cli(stable_dir)
    if stable_cli:
        return stable_cli

    source_dir = None
    for candidate in _runtime_source_candidates(module):
        if candidate == stable_dir:
            continue
        if _existing_cli(candidate):
            source_dir = candidate
            break

    if source_dir is None:
        return None

    stable_dir.mkdir(parents=True, exist_ok=True)
    for item in source_dir.iterdir():
        dest = stable_dir / item.name
        try:
            if item.is_dir():
                shutil.copytree(item, dest, dirs_exist_ok=True)
            else:
                if not dest.exists() or dest.stat().st_size != item.stat().st_size:
                    shutil.copy2(item, dest)
        except Exception:
            # If a DLL is locked by a running core, keep the already copied file.
            pass

    (stable_dir / "data").mkdir(parents=True, exist_ok=True)
    (stable_dir / "tmp").mkdir(parents=True, exist_ok=True)
    return _existing_cli(stable_dir)


def _read_settings_safely(module) -> dict:
    try:
        data = module.read_settings()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_settings_safely(module, data: dict) -> None:
    try:
        module.write_settings(data)
    except Exception:
        pass


def repair_cli_setting(module, cli_path: Path | None = None) -> Path | None:
    if cli_path is None:
        cli_path = ensure_portable_hiddify_runtime(module)
    if cli_path is None:
        try:
            cli_path = module.find_hiddify_cli()
        except Exception:
            return None

    settings = _read_settings_safely(module)
    current = Path(str(settings.get("hiddify_cli", "")))
    if not _existing_cli(current):
        settings["hiddify_cli"] = str(cli_path)
        _write_settings_safely(module, settings)
    return cli_path


def resolve_cli_for_background(module) -> Path | None:
    settings = _read_settings_safely(module)
    configured = Path(str(settings.get("hiddify_cli", "")))
    if _existing_cli(configured):
        return configured.resolve()
    return repair_cli_setting(module)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def is_retryable_error(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError | ConnectionAbortedError | ConnectionResetError):
        return True

    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in {408, 425, 429, 500, 502, 503, 504}

    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        return isinstance(
            reason,
            TimeoutError
            | ConnectionAbortedError
            | ConnectionResetError
            | socket.timeout
            | ssl.SSLError
            | OSError,
        )

    if isinstance(exc, socket.timeout | ssl.SSLError | OSError):
        return True

    return False


def fetch_bytes_with_retry(
    url: str,
    *,
    attempts: int = 4,
    timeout_seconds: float = 18.0,
    min_size: int = 1,
    user_agent: str = "Hiddify-TUN-Manager/1.0",
) -> bytes:
    last_error: BaseException | None = None

    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": user_agent,
                    "Accept": "*/*",
                    "Cache-Control": "no-cache",
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=timeout_seconds) as response:
                status = getattr(response, "status", 200)
                if status >= 400:
                    raise DownloadError(f"HTTP {status}")
                data = response.read()

            if len(data) < min_size:
                raise DownloadError(f"Downloaded payload too small: {len(data)} bytes")

            return data

        except BaseException as exc:
            last_error = exc
            if attempt >= attempts or not is_retryable_error(exc):
                break

            delay = min(12.0, 0.8 * (2 ** (attempt - 1))) + random.uniform(0.0, 0.7)
            time.sleep(delay)

    raise DownloadError(str(last_error or "download failed"))


def download_to_cache_or_use_existing(
    url: str,
    cache_path: Path,
    *,
    attempts: int = 4,
    timeout_seconds: float = 18.0,
    min_size: int = 1,
) -> DownloadResult:
    try:
        data = fetch_bytes_with_retry(
            url,
            attempts=attempts,
            timeout_seconds=timeout_seconds,
            min_size=min_size,
        )
        atomic_write_bytes(cache_path, data)
        return DownloadResult(path=cache_path, fresh=True)
    except Exception as exc:
        if cache_path.exists() and cache_path.stat().st_size >= min_size:
            return DownloadResult(path=cache_path, fresh=False, error=str(exc))
        raise DownloadError(str(exc)) from exc


def _cache_dir(module) -> Path:
    return Path(getattr(module, "APP_DIR")) / "cache"


def _profiles_cache_dir(module) -> Path:
    return _cache_dir(module) / "profiles"


def snapshot_good_profiles(module) -> None:
    cache_profiles = _profiles_cache_dir(module)
    cache_profiles.mkdir(parents=True, exist_ok=True)
    candidates: list[Path] = []
    for attr in ("GLOBAL_CONFIG", "GEO_CONFIG", "BASE_CONFIG", "PARSED_CONFIG"):
        value = getattr(module, attr, None)
        if value:
            candidates.append(Path(value))
    for src in candidates:
        if src and src.exists() and src.stat().st_size > 256:
            shutil.copy2(src, cache_profiles / src.name)


def restore_cached_profiles(module) -> str:
    cache_profiles = _profiles_cache_dir(module)
    targets = [Path(getattr(module, "GLOBAL_CONFIG")), Path(getattr(module, "GEO_CONFIG"))]
    cached_required = [cache_profiles / path.name for path in targets]

    if not all(path.exists() and path.stat().st_size > 256 for path in cached_required):
        existing = [path for path in targets if path.exists() and path.stat().st_size > 256]
        if len(existing) == len(targets):
            return "Свежая сборка не удалась, оставлены текущие рабочие profiles."
        raise FileNotFoundError("Нет свежей подписки и нет последнего рабочего cached profile.")

    for dst in targets:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cache_profiles / dst.name, dst)

    optional_paths: list[Path] = []
    for attr in ("BASE_CONFIG", "PARSED_CONFIG"):
        value = getattr(module, attr, None)
        if value:
            optional_paths.append(Path(value))

    for optional in optional_paths:
        cached = cache_profiles / optional.name
        if optional and cached.exists() and cached.stat().st_size > 256:
            optional.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached, optional)

    return "Использую последние рабочие cached profiles."


class CachedSubscriptionResponse:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.status = 200
        self._file = None

    def __enter__(self):
        self._file = self.path.open("rb")
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        if self._file is not None:
            self._file.close()

    def read(self, *args, **kwargs) -> bytes:
        if self._file is None:
            return self.path.read_bytes()
        return self._file.read(*args, **kwargs)


def normalize_windows_json_path(path: Path) -> str:
    return str(path.resolve())


def ensure_geo_ruleset_cache(rule_sets_dir: Path, *, allow_download: bool = True) -> dict[str, RuleSetStatus]:
    rule_sets_dir.mkdir(parents=True, exist_ok=True)
    statuses: dict[str, RuleSetStatus] = {}

    for tag, url in GEO_RULESETS.items():
        cache_path = rule_sets_dir / f"{tag}.srs"
        if not allow_download:
            ready = cache_path.exists() and cache_path.stat().st_size >= 128
            statuses[tag] = RuleSetStatus(
                tag=tag,
                path=cache_path if ready else None,
                ready=ready,
                fresh=False,
                error=None if ready else "cache missing",
            )
            continue
        try:
            result = download_to_cache_or_use_existing(
                url,
                cache_path,
                attempts=3,
                timeout_seconds=16,
                min_size=128,
            )
            statuses[tag] = RuleSetStatus(
                tag=tag,
                path=result.path,
                ready=True,
                fresh=result.fresh,
                error=result.error,
            )
        except Exception as exc:
            ready = cache_path.exists() and cache_path.stat().st_size >= 128
            statuses[tag] = RuleSetStatus(
                tag=tag,
                path=cache_path if ready else None,
                ready=ready,
                fresh=False,
                error=str(exc),
            )

    return statuses


def rule_set_tags_in_rule(rule: dict[str, Any]) -> set[str]:
    value = rule.get("rule_set")
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        return {str(item) for item in value if isinstance(item, str)}
    return set()


def strip_missing_rule_set_refs_from_rule(
    rule: dict[str, Any],
    *,
    missing_tags: set[str],
) -> dict[str, Any] | None:
    rule = dict(rule)

    if rule.get("type") == "logical" and isinstance(rule.get("rules"), list):
        children: list[Any] = []
        for child in rule["rules"]:
            if not isinstance(child, dict):
                children.append(child)
                continue
            cleaned = strip_missing_rule_set_refs_from_rule(child, missing_tags=missing_tags)
            if cleaned is not None:
                children.append(cleaned)
        if not children:
            return None
        rule["rules"] = children
        return rule

    tags = rule_set_tags_in_rule(rule)
    if not tags:
        return rule

    remaining = [tag for tag in tags if tag not in missing_tags]
    if not remaining:
        return None

    if isinstance(rule.get("rule_set"), str):
        rule["rule_set"] = remaining[0]
    elif isinstance(rule.get("rule_set"), list):
        rule["rule_set"] = remaining
    return rule


def strip_missing_rule_set_refs(
    rules: list[Any],
    *,
    missing_tags: set[str],
) -> list[Any]:
    cleaned_rules: list[Any] = []
    for rule in rules:
        if not isinstance(rule, dict):
            cleaned_rules.append(rule)
            continue
        cleaned = strip_missing_rule_set_refs_from_rule(rule, missing_tags=missing_tags)
        if cleaned is not None:
            cleaned_rules.append(cleaned)
    return cleaned_rules


def has_ru_domain_suffix_fallback(rules: list[Any]) -> bool:
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("outbound") != "direct":
            continue
        suffix = rule.get("domain_suffix")
        if isinstance(suffix, str) and suffix.lower() == "ru":
            return True
        if isinstance(suffix, list) and any(str(item).lower() == "ru" for item in suffix):
            return True
    return False


def insert_ru_domain_suffix_fallback(route: dict[str, Any]) -> None:
    rules = route.setdefault("rules", [])
    if not isinstance(rules, list):
        rules = []
        route["rules"] = rules
    if has_ru_domain_suffix_fallback(rules):
        return
    rules.insert(0, {"domain_suffix": ["ru"], "outbound": "direct"})


def replace_geo_rule_sets_with_local(
    config: dict[str, Any],
    *,
    rule_sets_dir: Path,
    allow_download: bool = True,
) -> dict[str, RuleSetStatus]:
    statuses = ensure_geo_ruleset_cache(rule_sets_dir, allow_download=allow_download)
    route = config.setdefault("route", {})
    old_rule_sets = route.get("rule_set")
    if not isinstance(old_rule_sets, list):
        old_rule_sets = []

    kept_rule_sets = [
        item
        for item in old_rule_sets
        if not (isinstance(item, dict) and item.get("tag") in GEO_RULESETS)
    ]

    missing_tags: set[str] = set()
    for tag in GEO_RULESETS:
        status = statuses[tag]
        if status.ready and status.path:
            kept_rule_sets.append(
                {
                    "type": "local",
                    "tag": tag,
                    "format": "binary",
                    "path": normalize_windows_json_path(status.path),
                }
            )
        else:
            missing_tags.add(tag)

    route["rule_set"] = kept_rule_sets

    if missing_tags:
        rules = route.setdefault("rules", [])
        if isinstance(rules, list):
            route["rules"] = strip_missing_rule_set_refs(rules, missing_tags=missing_tags)
        insert_ru_domain_suffix_fallback(route)

    return statuses


def normalize_geo_profile_rule_sets(
    module,
    profile_path: Path | None = None,
    *,
    allow_download: bool = True,
) -> dict[str, RuleSetStatus]:
    profile = Path(profile_path or getattr(module, "GEO_CONFIG"))
    if not profile.exists():
        return {}

    config = module.load_json(profile)
    statuses = replace_geo_rule_sets_with_local(
        config,
        rule_sets_dir=Path(getattr(module, "APP_DIR")) / "rule_sets",
        allow_download=allow_download,
    )
    module.save_json(profile, config)
    return statuses


def format_ruleset_statuses(statuses: dict[str, RuleSetStatus]) -> list[str]:
    lines: list[str] = []
    for tag, status in statuses.items():
        if status.ready and status.fresh:
            lines.append(f"{tag}: local fresh rule-set -> {status.path}")
        elif status.ready:
            lines.append(f"{tag}: local cached rule-set -> {status.path}")
        else:
            lines.append(f"{tag}: no local cache, fallback .ru direct is active")
    return lines


def merge_unique_strings(existing: object, additions: list[str]) -> list[str]:
    values: list[str] = []

    if isinstance(existing, str):
        values.append(existing)
    elif isinstance(existing, list):
        values.extend(str(item) for item in existing if isinstance(item, str))

    for item in additions:
        if item and item not in values:
            values.append(item)

    return values


def collect_tailscale_route_excludes(module) -> list[str]:
    excludes = list(TAILSCALE_BASE_ROUTE_EXCLUDES)

    if os.name != "nt":
        return excludes

    result = module.run_ps_json(
        r"""
        $tailscale = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -match 'Tailscale' -or
                $_.InterfaceDescription -match 'Tailscale'
            })

        $indexes = @($tailscale | ForEach-Object { $_.ifIndex })

        Get-NetRoute -ErrorAction SilentlyContinue |
            Where-Object {
                ($indexes -contains $_.InterfaceIndex) -or
                ($_.InterfaceAlias -match 'Tailscale')
            } |
            Select-Object DestinationPrefix, InterfaceAlias, InterfaceIndex
        """
    )

    for item in module.as_list(result):
        if not isinstance(item, dict):
            continue

        prefix = str(item.get("DestinationPrefix", "")).strip()
        if not prefix or "/" not in prefix or prefix in TAILSCALE_SKIP_ROUTE_PREFIXES:
            continue

        if prefix not in excludes:
            excludes.append(prefix)

    return excludes


def apply_tailscale_compat_to_config(config: dict[str, Any], module) -> list[str]:
    excludes = collect_tailscale_route_excludes(module)
    inbounds = config.setdefault("inbounds", [])
    if not isinstance(inbounds, list):
        return excludes

    for inbound in inbounds:
        if not isinstance(inbound, dict) or inbound.get("type") != "tun":
            continue

        inbound["route_exclude_address"] = merge_unique_strings(
            inbound.get("route_exclude_address"),
            excludes,
        )
        # Keep generated configs on the non-deprecated sing-box field.
        inbound.pop("inet4_route_exclude_address", None)
        inbound.pop("inet6_route_exclude_address", None)

    route = config.setdefault("route", {})
    if isinstance(route, dict):
        route.setdefault("auto_detect_interface", True)

    return excludes


def resolve_host_best_effort(host: str, *, timeout_seconds: float = 4.0) -> bool:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout_seconds)
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False
    finally:
        socket.setdefaulttimeout(old_timeout)


def tail_recent_logs(logs_dir: Path, *, max_bytes_per_file: int = 120_000) -> str:
    if not logs_dir.exists():
        return ""

    chunks: list[str] = []
    files = sorted(
        logs_dir.glob("*.log"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )[:10]
    for path in files:
        try:
            chunks.append(path.read_bytes()[-max_bytes_per_file:].decode("utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks)


def classify_failure_from_logs(logs_dir: Path) -> str:
    text = tail_recent_logs(logs_dir).lower()
    if "cannot create a file when that file already exists" in text:
        return "TUN interface ещё занят старым запуском. Stop-and-wait не дождался освобождения tun0."
    if "tls handshake timeout" in text and "rule-set" in text:
        return "Remote rule-set не скачался во время старта. Geo profile должен использовать local cached .srs."
    if "access is denied" in text or "a required privilege is not held" in text or "permission denied" in text:
        return "Нет elevated прав для TUN или UAC не подтверждён."
    if "data/clash.db" in text or "initialize cache-file" in text:
        return "HiddifyCli запущен из неправильной WorkingDirectory."
    if "unknown load balance strategy" in text:
        return "Пустая/битая strategy у balancer. Нужна нормализация selector перед srun."
    if "dns" in text and ("timeout" in text or "context deadline exceeded" in text):
        return "DNS timeout. Проверь DoH через selected outbound и DNS hijack."
    return "Причина не распознана по логам."


def collect_status_production(module):
    try:
        process_ok = bool(module.hiddify_process_exists())
    except Exception:
        process_ok = False

    try:
        adapters = module.get_tun_adapters()
    except Exception:
        adapters = []

    try:
        routes = module.get_default_like_routes()
    except Exception:
        routes = []

    try:
        tailscale_excludes = collect_tailscale_route_excludes(module)
    except Exception:
        tailscale_excludes = list(TAILSCALE_BASE_ROUTE_EXCLUDES)

    adapter_ok = bool(adapters)
    try:
        route_ok = bool(module.route_goes_through_tun(adapters, routes))
    except Exception:
        route_ok = False

    dns_ok = resolve_host_best_effort("cloudflare-dns.com", timeout_seconds=3.5)
    youtube_dns_ok = resolve_host_best_effort("youtube.com", timeout_seconds=3.5)

    try:
        ip = module.get_public_ip(timeout=5) or "нет ответа"
    except Exception:
        ip = "нет ответа"

    try:
        country = module.external_text("https://ifconfig.co/country-iso", timeout=5) or "нет ответа"
    except Exception:
        country = "нет ответа"

    try:
        geo_ok = Path(module.GEO_CONFIG).exists()
        global_ok = Path(module.GLOBAL_CONFIG).exists()
    except Exception:
        geo_ok = False
        global_ok = False

    vpn_on = process_ok or adapter_ok or route_ok

    adapters_text = json.dumps(adapters, ensure_ascii=False, indent=2) if adapters else "(нет)"
    routes_text = json.dumps(routes, ensure_ascii=False, indent=2) if routes else "(нет)"

    text = (
        f"Внешний IP: {ip}\n"
        f"Страна GeoIP: {country} (справочно, не критерий ошибки VPN)\n\n"
        f"HiddifyCli process: {process_ok}\n"
        f"TUN adapter evidence: {adapter_ok}\n"
        f"Route evidence: {route_ok}\n"
        f"DNS: cloudflare={dns_ok}, youtube={youtube_dns_ok}\n\n"
        f"Tailscale coexist route_exclude_address:\n"
        f"{json.dumps(tailscale_excludes, ensure_ascii=False, indent=2)}\n\n"
        f"Адаптеры:\n{adapters_text}\n"
        f"Маршруты:\n{routes_text}\n"
        f"Файлы профилей:\n{module.validate_config_files()}\n\n"
        f"Последний лог VPN:\n{module.latest_box_log_tail()}"
    )

    if process_ok and (adapter_ok or route_ok):
        vpn = "CLI VPN включён: HiddifyCli работает, TUN/route evidence найден."
    elif process_ok:
        vpn = (
            "CLI VPN работает по process/DNS-признакам. Windows adapter/route check может "
            "запаздывать или возвращать неполную картину; validator подтвердит итог отдельно."
        )
    elif adapter_ok or route_ok:
        vpn = "TUN/route активен, но HiddifyCli process не найден. Возможно, туннель поднят другим клиентом."
    else:
        vpn = "VPN выключен: HiddifyCli/TUN/route не найдены."

    if geo_ok and global_ok:
        profiles = "Профили собраны: доступны «Гео-режим» и «Глобальный VPN»."
    elif geo_ok or global_ok:
        profiles = "Профили собраны частично. Лучше снова нажать «Собрать два профиля»."
    else:
        profiles = "Профили не собраны. Вставь ссылку и нажми «Собрать два профиля»."

    proxy = "System Proxy/WinHTTP не используется. Tailscale не останавливается и исключён из Hiddify TUN routes."
    short = f"{'VPN включён' if vpn_on else 'VPN выключен'} | IP: {ip} | {country}"

    return module.StatusInfo(
        text=text,
        short=short,
        vpn=vpn,
        profiles=profiles,
        proxy=proxy,
    )


def validate_vpn_state_machine(
    module,
    public_ip_before: str | None,
    logs_dir: Path,
    *,
    timeout_seconds: int = 90,
    poll_interval_seconds: float = 2.0,
    start_id: int | None = None,
    current_start_id: Callable[[], int | None] | None = None,
    cancel_event: threading.Event | None = None,
):
    deadline = time.monotonic() + timeout_seconds
    best_process_ok = False
    best_adapter_ok = False
    best_route_ok = False
    best_dns_ok = False
    best_youtube_dns_ok = False
    last_public_ip: str | None = None
    full_hits = 0
    proxy_hits = 0
    poll_index = 0
    state = ValidationState.WAITING

    while time.monotonic() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            state = ValidationState.CANCELLED
            break

        if start_id is not None and current_start_id is not None and start_id != current_start_id():
            state = ValidationState.STALE
            break

        try:
            process_ok = bool(module.hiddify_process_exists())
        except Exception:
            process_ok = False

        try:
            adapters = module.get_tun_adapters()
        except Exception:
            adapters = []

        try:
            routes = module.get_default_like_routes()
        except Exception:
            routes = []

        adapter_ok = bool(adapters)
        try:
            route_ok = bool(module.route_goes_through_tun(adapters, routes))
        except Exception:
            route_ok = False

        dns_ok = resolve_host_best_effort("cloudflare-dns.com")
        youtube_dns_ok = resolve_host_best_effort("youtube.com")

        if poll_index == 0 or poll_index % 4 == 0:
            try:
                public_ip = module.get_public_ip(timeout=6)
            except Exception:
                public_ip = None
            if public_ip:
                last_public_ip = public_ip
        poll_index += 1

        best_process_ok = best_process_ok or process_ok
        best_adapter_ok = best_adapter_ok or adapter_ok
        best_route_ok = best_route_ok or route_ok
        best_dns_ok = best_dns_ok or dns_ok
        best_youtube_dns_ok = best_youtube_dns_ok or youtube_dns_ok

        ip_changed = bool(
            public_ip_before
            and last_public_ip
            and public_ip_before.strip() != last_public_ip.strip()
        )

        full_now = process_ok and adapter_ok and route_ok and dns_ok and youtube_dns_ok
        if public_ip_before is not None:
            full_now = full_now and ip_changed

        proxy_now = process_ok and ip_changed and dns_ok and youtube_dns_ok

        full_hits = full_hits + 1 if full_now else 0
        proxy_hits = proxy_hits + 1 if proxy_now else 0

        if full_hits >= 2:
            return module.VpnValidationResult(
                ok=True,
                process_ok=True,
                adapter_ok=True,
                route_ok=True,
                ip_changed=ip_changed,
                dns_ok=True,
                youtube_dns_ok=True,
                public_ip_before=public_ip_before,
                public_ip_after=last_public_ip,
                reason="VPN работает: процесс жив, TUN adapter найден, route идёт через TUN, DNS работает.",
            )

        if proxy_hits >= 2:
            return module.VpnValidationResult(
                ok=True,
                process_ok=True,
                adapter_ok=best_adapter_ok,
                route_ok=best_route_ok,
                ip_changed=True,
                dns_ok=True,
                youtube_dns_ok=True,
                public_ip_before=public_ip_before,
                public_ip_after=last_public_ip,
                reason=(
                    "VPN работает: public IP изменился, HiddifyCli жив, DNS работает. "
                    "Windows adapter/route check нестабилен; GeoIP provider может расходиться по стране."
                ),
            )

        time.sleep(poll_interval_seconds)

    final_ip_changed = bool(
        public_ip_before
        and last_public_ip
        and public_ip_before.strip() != last_public_ip.strip()
    )

    if state == ValidationState.STALE:
        reason = f"Start #{start_id}: stale validation ignored."
    elif state == ValidationState.CANCELLED:
        reason = f"Start #{start_id}: validation cancelled."
    else:
        reason = classify_failure_from_logs(logs_dir)

    if state not in {ValidationState.STALE, ValidationState.CANCELLED}:
        if best_process_ok and final_ip_changed and best_dns_ok and best_youtube_dns_ok:
            return module.VpnValidationResult(
                ok=True,
                process_ok=best_process_ok,
                adapter_ok=best_adapter_ok,
                route_ok=best_route_ok,
                ip_changed=True,
                dns_ok=best_dns_ok,
                youtube_dns_ok=best_youtube_dns_ok,
                public_ip_before=public_ip_before,
                public_ip_after=last_public_ip,
                reason=(
                    "VPN работает по proxy-признакам: IP изменился, процесс жив, DNS работает. "
                    "Adapter/route не стали стабильными в validator window."
                ),
            )

    return module.VpnValidationResult(
        ok=False,
        process_ok=best_process_ok,
        adapter_ok=best_adapter_ok,
        route_ok=best_route_ok,
        ip_changed=final_ip_changed,
        dns_ok=best_dns_ok,
        youtube_dns_ok=best_youtube_dns_ok,
        public_ip_before=public_ip_before,
        public_ip_after=last_public_ip,
        reason=reason,
    )


def patch_runtime_compat(module) -> None:
    original_find_hiddify_cli = module.find_hiddify_cli
    original_ensure_tun = module.ensure_tun
    original_set_autostart = module.set_autostart
    original_is_autostart_enabled = module.is_autostart_enabled
    original_run_elevated_powershell = module.run_elevated_powershell
    original_init = module.HiddifyTunManager.__init__
    original_build_ui = module.HiddifyTunManager.build_ui
    original_on_done = module.HiddifyTunManager.on_done
    original_current_cli_path = module.HiddifyTunManager.current_cli_path
    original_get_tun_adapters = module.get_tun_adapters
    original_build_profiles = module.build_profiles
    original_apply_selector_to_profiles = module.apply_selector_to_profiles

    def patched_find_hiddify_cli():
        portable_cli = ensure_portable_hiddify_runtime(module)
        if portable_cli:
            return portable_cli.resolve()
        return original_find_hiddify_cli()

    def patched_ensure_tun(config):
        original_ensure_tun(config)
        inbounds = config.setdefault("inbounds", [])
        tun = None
        for inbound in inbounds:
            if isinstance(inbound, dict) and inbound.get("type") == "tun":
                tun = inbound
                break
        if tun is None:
            tun = {"type": "tun", "tag": "tun-in"}
            inbounds.insert(0, tun)

        # Conservative Windows 10/11 profile. IPv6 TUN + jumbo MTU caused
        # flaky DNS/route behavior on several Win10 hosts.
        tun["tag"] = tun.get("tag") or "tun-in"
        tun["interface_name"] = "tun0"
        tun["address"] = ["172.19.0.1/30"]
        tun["mtu"] = 1200
        tun["auto_route"] = True
        tun["strict_route"] = True
        tun["stack"] = "gvisor"
        tun["sniff"] = True
        tun["endpoint_independent_nat"] = True
        apply_tailscale_compat_to_config(config, module)
        tun.pop("inet4_address", None)
        tun.pop("inet6_address", None)

    def patched_set_autostart(enabled):
        original_set_autostart(enabled)
        if os.name != "nt":
            return

        command = module.app_launch_command(True)
        if enabled:
            args = [
                "schtasks.exe",
                "/Create",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
                "/TR",
                command,
            ]
        else:
            args = ["schtasks.exe", "/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"]

        # Scheduled Task with highest privileges gives best chance to start TUN
        # after reboot without a second UAC prompt. If Windows denies it, HKCU Run
        # from original_set_autostart still keeps the GUI autostart working.
        try:
            subprocess.run(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=15,
            )
        except Exception:
            pass

    def patched_is_autostart_enabled():
        if original_is_autostart_enabled():
            return True
        if os.name != "nt":
            return False
        try:
            cp = subprocess.run(
                ["schtasks.exe", "/Query", "/TN", AUTOSTART_TASK_NAME],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=8,
            )
            return cp.returncode == 0
        except Exception:
            return False

    def patched_run_elevated_powershell(script):
        settings = _read_settings_safely(module)
        conflict_cleanup = r"""
$ErrorActionPreference = 'SilentlyContinue'
Get-Process -Name Hiddify,HiddifyCli,v2rayN,v2RayTun,sing-box,xray,v2ray,nekobox,nekobox_core,clash-verge,verge-mihomo,clash,mihomo,openvpn,openvpn-gui |
    Stop-Process -Force
Stop-Service openvpnservice,openvpnservicelegacy,OpenVPNService,OpenVPNServiceInteractive,openvpnserv,openvpnserv2 -Force
Start-Sleep -Seconds 1
"""
        script = conflict_cleanup + "\n" + script
        if os.name == "nt" and settings.get("autostart"):
            command = module.app_launch_command(True).replace("'", "''")
            task_name = AUTOSTART_TASK_NAME.replace("'", "''")
            task_bootstrap = f"""
$AutostartTaskName = '{task_name}'
$AutostartCommand = '{command}'
try {{
    & schtasks.exe /Create /TN $AutostartTaskName /SC ONLOGON /RL HIGHEST /F /TR $AutostartCommand | Out-Null
}} catch {{}}
"""
            script = task_bootstrap + "\n" + script
        return original_run_elevated_powershell(script)

    def patched_get_tun_adapters():
        result = module.run_ps_json(
            r"""
            Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
            Where-Object {
                (
                    $_.Name -match '^(tun0|sing-tun|sing|hiddify|mihomo|clash-meta)' -or
                    $_.InterfaceDescription -match '(wintun|sing|hiddify|mihomo|clash)'
                ) -and
                $_.Name -notmatch '(Tailscale|OpenVPN|TAP|Bluetooth)' -and
                $_.InterfaceDescription -notmatch '(Tailscale|OpenVPN|TAP|Bluetooth)'
            } |
            Select-Object Name,InterfaceDescription,ifIndex,Status
            """
        )
        adapters = [x for x in module.as_list(result) if isinstance(x, dict)]
        if adapters:
            return adapters
        return []

    def patched_build_profiles(cli_path, subscription_url, keep_subscription_file=False):
        snapshot_good_profiles(module)

        cache_file = _cache_dir(module) / "subscription.txt"
        try:
            result = download_to_cache_or_use_existing(
                subscription_url,
                cache_file,
                attempts=4,
                timeout_seconds=18,
                min_size=16,
            )
        except Exception as exc:
            restore_message = restore_cached_profiles(module)
            statuses = normalize_geo_profile_rule_sets(module, allow_download=False)
            return "\n".join(
                [f"Свежая подписка не скачалась: {exc}. {restore_message}", *format_ruleset_statuses(statuses)]
            )

        original_urlopen = urllib.request.urlopen

        def cached_subscription_urlopen(req, *args, **kwargs):
            target_url = getattr(req, "full_url", None) or str(req)
            if target_url == subscription_url:
                return CachedSubscriptionResponse(result.path)
            return original_urlopen(req, *args, **kwargs)

        try:
            urllib.request.urlopen = cached_subscription_urlopen
            message = original_build_profiles(cli_path, subscription_url, keep_subscription_file)
            snapshot_good_profiles(module)
        except Exception as exc:
            restore_message = restore_cached_profiles(module)
            statuses = normalize_geo_profile_rule_sets(module, allow_download=False)
            return "\n".join(
                [f"Сборка по свежей подписке не удалась: {exc}. {restore_message}", *format_ruleset_statuses(statuses)]
            )
        finally:
            urllib.request.urlopen = original_urlopen

        try:
            statuses = normalize_geo_profile_rule_sets(module)
            status_lines = format_ruleset_statuses(statuses)
        except Exception as exc:
            status_lines = [f"Geo rule-set normalization skipped: {exc}"]

        freshness = "Подписка обновлена." if result.fresh else (
            f"Свежая подписка не скачалась, использую cached subscription: {result.error}"
        )
        return "\n".join([freshness, message, *status_lines])

    def patched_apply_selector_to_profiles(selected):
        result = original_apply_selector_to_profiles(selected)
        try:
            normalize_geo_profile_rule_sets(module, allow_download=False)
        except Exception:
            pass
        return result

    def _set_update_on_launch(self, _state=None):
        enabled = bool(self.update_on_launch_check.isChecked())
        self.settings["update_subscription_on_launch"] = enabled
        module.write_settings(self.settings)
        self.log(
            "Автообновление подписки при запуске "
            + ("включено." if enabled else "выключено.")
        )

    def patched_build_ui(self):
        original_build_ui(self)
        self.update_on_launch_check = module.QCheckBox("Обновлять подписку при запуске приложения")
        self.update_on_launch_check.setToolTip(
            "При старте менеджер скачает HTTP subscription заново и пересоберёт TUN-профили перед автозапуском VPN."
        )
        self.update_on_launch_check.setChecked(
            bool(self.settings.get("update_subscription_on_launch", True))
        )
        self.update_on_launch_check.stateChanged.connect(lambda state: _set_update_on_launch(self, state))
        try:
            layout = self.centralWidget().layout()
            layout.insertWidget(2, self.update_on_launch_check)
        except Exception:
            pass

    def patched_on_done(self, message):
        if message in {STARTUP_UPDATE_DONE, STARTUP_UPDATE_DONE_AUTOSTART}:
            self.log("Автообновление подписки завершено, профили пересобраны.")
            self.refresh_selector_options()
            self.refresh_status()
            if message == STARTUP_UPDATE_DONE_AUTOSTART:
                _auto_start_vpn_if_needed(self)
            return
        original_on_done(self, message)

    def _update_subscription_on_launch(self):
        settings = _read_settings_safely(module)
        if not settings.get("update_subscription_on_launch", True):
            if settings.get("autostart") and "--minimized" in sys.argv:
                _auto_start_vpn_if_needed(self)
            return
        if getattr(self, "_startup_update_running", False):
            return

        subscription_url = ""
        try:
            if hasattr(self, "sub_edit"):
                subscription_url = self.sub_edit.text().strip()
        except Exception:
            pass
        subscription_url = subscription_url or str(settings.get("subscription_url", "")).strip()
        if not subscription_url:
            self.log("Автообновление подписки пропущено: ссылка не задана.")
            if settings.get("autostart") and "--minimized" in sys.argv:
                _auto_start_vpn_if_needed(self)
            return

        self._startup_update_running = True
        should_autostart = bool(settings.get("autostart") and "--minimized" in sys.argv)

        def worker():
            try:
                self.signals.log.emit("Автообновление подписки: скачиваю subscription и пересобираю профили.")
                cli = resolve_cli_for_background(module)
                if cli is None:
                    raise FileNotFoundError("HiddifyCli.exe не найден автоматически.")
                keep_subscription = bool(settings.get("keep_subscription_file", True))
                module.build_profiles(cli, subscription_url, keep_subscription)
                selected = str(settings.get("selected_selector", "balance")).strip() or "balance"
                try:
                    module.apply_selector_to_profiles(selected)
                except Exception as exc:
                    self.signals.log.emit(f"Selector не применён автоматически: {exc}")
                self.signals.done.emit(
                    STARTUP_UPDATE_DONE_AUTOSTART if should_autostart else STARTUP_UPDATE_DONE
                )
            except Exception as exc:
                self.signals.error.emit(f"Автообновление подписки при запуске не удалось: {exc}")
                if should_autostart:
                    self.signals.done.emit(STARTUP_UPDATE_DONE_AUTOSTART)
            finally:
                self._startup_update_running = False

        threading.Thread(target=worker, daemon=True).start()

    def patched_start_profile_clicked(self, profile_path, title):
        if not hasattr(self, "_vpn_launch_lock"):
            self._vpn_launch_lock = threading.Lock()
        if getattr(self, "is_starting_vpn", False) or not self._vpn_launch_lock.acquire(blocking=False):
            self.log("Запуск VPN уже выполняется. Я дождусь проверки процесса, адаптера, route и DNS.")
            return

        profile_path = Path(profile_path)
        if not profile_path.exists():
            self._vpn_launch_lock.release()
            module.QMessageBox.warning(self, "Профиль не собран", "Сначала нажми «Собрать два профиля».")
            return

        try:
            cli_path = self.current_cli_path()
            if hasattr(self, "selector_combo") and self.selector_combo.isEnabled():
                selected = self.selector_combo.currentText().strip()
                if selected and selected != "Сначала собери профили":
                    module.apply_selector_to_profiles(selected)
                    self.settings["selected_selector"] = selected
                    module.write_settings(self.settings)

            config = module.load_json(profile_path)
            is_global_profile = profile_path.resolve() == Path(module.GLOBAL_CONFIG).resolve()
            log_filename = "global_vpn_box.log" if is_global_profile else "geo_ru_box.log"
            requested_selector = str(self.settings.get("selected_selector", "balance")).strip() or "balance"
            if hasattr(self, "selector_combo") and self.selector_combo.isEnabled():
                combo_selector = self.selector_combo.currentText().strip()
                if combo_selector:
                    requested_selector = combo_selector
            module.normalize_profile_config(
                config,
                requested_selector=requested_selector,
                global_profile=is_global_profile,
                log_filename=log_filename,
            )
            tailscale_excludes = apply_tailscale_compat_to_config(config, module)
            module.save_json(profile_path, config)
            self.log(
                "Tailscale coexist: исключаю из Hiddify TUN routes: "
                + ", ".join(tailscale_excludes)
            )
            if not is_global_profile:
                statuses = normalize_geo_profile_rule_sets(module, profile_path, allow_download=False)
                for line in format_ruleset_statuses(statuses):
                    self.log(line)
        except Exception as exc:
            self._vpn_launch_lock.release()
            self.on_error(f"Профиль не прошёл нормализацию: {exc}")
            return

        answer = module.QMessageBox.question(
            self,
            "Запуск VPN",
            f"Запустить «{title}»?\n\n"
            "Для переключения будут закрыты конфликтующие VPN/TUN-клиенты: HiddifyCli, v2RayTun, NekoBox, Clash, OpenVPN.",
        )
        if answer != module.QMessageBox.StandardButton.Yes:
            self._vpn_launch_lock.release()
            return

        old_cancel_event = getattr(self, "_vpn_cancel_event", None)
        if old_cancel_event is not None:
            old_cancel_event.set()
        self._vpn_cancel_event = threading.Event()
        self._vpn_start_id = int(getattr(self, "_vpn_start_id", 0)) + 1
        start_id = self._vpn_start_id
        self.is_starting_vpn = True
        if hasattr(self, "global_btn"):
            self.global_btn.setEnabled(False)
        if hasattr(self, "geo_btn"):
            self.geo_btn.setEnabled(False)

        public_ip_before = module.get_public_ip()
        stamp = time.strftime("%Y%m%d_%H%M%S")
        launcher_log = module.LOG_DIR / f"launcher_{profile_path.stem}_{stamp}.log"
        stderr_log = module.LOG_DIR / f"hiddifycli_stderr_{profile_path.stem}_{stamp}.log"
        stdout_log = module.LOG_DIR / f"hiddifycli_stdout_{profile_path.stem}_{stamp}.log"
        pid_file = module.LOG_DIR / "hiddifycli.pid"

        script = f"""
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path {module.quote_ps(module.LOG_DIR)} | Out-Null
function Write-LauncherLog([string]$Message) {{
    $line = "[{{0}}] {{1}}" -f (Get-Date -Format "HH:mm:ss"), $Message
    Add-Content -LiteralPath {module.quote_ps(launcher_log)} -Value $line -Encoding UTF8
}}
function Stop-NicelyThenForce([string[]]$Names) {{
    foreach ($name in $Names) {{
        $items = Get-Process -Name $name -ErrorAction SilentlyContinue
        foreach ($proc in $items) {{
            try {{
                Write-LauncherLog "Stopping process: $($proc.ProcessName) PID=$($proc.Id)"
                if ($proc.MainWindowHandle -ne 0) {{
                    [void]$proc.CloseMainWindow()
                    Start-Sleep -Milliseconds 1200
                }}
                if (-not $proc.HasExited) {{
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                }}
            }} catch {{
                Write-LauncherLog "Failed to stop $name : $($_.Exception.Message)"
            }}
        }}
    }}
}}
function Test-CoreAlive {{
    $p = Get-Process -Name "HiddifyCli","sing-box","xray" -ErrorAction SilentlyContinue
    return [bool]$p
}}
function Get-TunAdapters {{
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
        Where-Object {{
            (
                $_.Name -match '^(tun0|sing-tun|sing|hiddify)' -or
                $_.InterfaceDescription -match '(sing|hiddify)'
            ) -and
            $_.Name -notmatch 'Tailscale' -and
            $_.InterfaceDescription -notmatch 'Tailscale'
        }}
}}
$Cli = Get-Item -LiteralPath {module.quote_ps(cli_path)}
$CliDir = $Cli.DirectoryName
$Profile = {module.quote_ps(profile_path)}
if (-not (Test-Path -LiteralPath $Profile)) {{ throw "Profile not found: $Profile" }}
New-Item -ItemType Directory -Force -Path (Join-Path $CliDir 'data') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $CliDir 'tmp') | Out-Null
Write-LauncherLog "StartId: {start_id}"
Write-LauncherLog "Stop-and-wait old core"
Stop-NicelyThenForce -Names @('HiddifyCli','sing-box','xray','v2ray','v2RayTun')
Stop-Service openvpnservice,openvpnservicelegacy,OpenVPNService,OpenVPNServiceInteractive,openvpnserv,openvpnserv2 -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
for ($i = 0; $i -lt 40; $i++) {{
    if (-not (Test-CoreAlive)) {{
        Write-LauncherLog "Core processes are gone."
        break
    }}
    Start-Sleep -Milliseconds 250
}}
Stop-NicelyThenForce -Names @('Hiddify','v2rayN','nekobox','nekobox_core','clash-verge','verge-mihomo','clash','mihomo','openvpn','openvpn-gui')
for ($i = 0; $i -lt 16; $i++) {{
    $tun = @(Get-TunAdapters)
    if ($tun.Count -eq 0) {{
        Write-LauncherLog "TUN adapter is gone."
        break
    }}
    Write-LauncherLog "TUN adapter still present, waiting..."
    Start-Sleep -Milliseconds 500
}}
Start-Sleep -Seconds 2
$ArgString = '--disable-color srun -c "' + $Profile + '"'
Write-LauncherLog "CLI: $($Cli.FullName)"
Write-LauncherLog "WorkingDirectory: $CliDir"
Write-LauncherLog "Profile: $Profile"
Write-LauncherLog "Mode: srun"
Write-LauncherLog "Args: $ArgString"
$Process = Start-Process -FilePath $Cli.FullName -ArgumentList $ArgString -WorkingDirectory $CliDir -WindowStyle Hidden -RedirectStandardOutput {module.quote_ps(stdout_log)} -RedirectStandardError {module.quote_ps(stderr_log)} -PassThru
Set-Content -LiteralPath {module.quote_ps(pid_file)} -Value $Process.Id -Encoding ASCII
Write-LauncherLog "STARTED PID=$($Process.Id)"
Write-LauncherLog "STDOUT={stdout_log}"
Write-LauncherLog "STDERR={stderr_log}"
"""
        try:
            module.run_elevated_powershell(script)
            self.log(f"Запрошен UAC. После подтверждения стартует: {profile_path.name}")
            self.validate_vpn_after_start(public_ip_before, start_id)
        except Exception as exc:
            if hasattr(self, "_vpn_launch_lock"):
                try:
                    self._vpn_launch_lock.release()
                except RuntimeError:
                    pass
            self.finish_start_ui()
            self.on_error(str(exc))

    def patched_current_cli_path(self):
        try:
            cli = original_current_cli_path(self)
            if _existing_cli(cli):
                return cli
        except Exception:
            pass

        cli = repair_cli_setting(module)
        if cli is None:
            raise FileNotFoundError("HiddifyCli.exe не найден. Переустанови приложение или укажи путь вручную.")

        try:
            self.cli_edit.setText(str(cli))
            self.save_cli_path(cli)
            self.log(f"HiddifyCli найден автоматически: {cli}")
        except Exception:
            pass
        return cli

    def patched_validate_vpn(public_ip_before, logs_dir, timeout_seconds=90):
        return validate_vpn_state_machine(
            module,
            public_ip_before,
            logs_dir,
            timeout_seconds=max(int(timeout_seconds or 90), 60),
        )

    def patched_collect_status():
        return collect_status_production(module)

    def patched_reset_proxy_clicked(self):
        self.log("System Proxy/WinHTTP не трогаю: TUN запускается без proxy-reset.")
        try:
            self.refresh_status()
        except Exception:
            pass

    def patched_stop_vpn_clicked(self):
        ok = module.QMessageBox.question(
            self,
            "Остановить VPN",
            "Остановить текущий HiddifyCli VPN?",
        )
        if ok != module.QMessageBox.StandardButton.Yes:
            return

        cancel_event = getattr(self, "_vpn_cancel_event", None)
        if cancel_event is not None:
            cancel_event.set()

        script = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Stop-NicelyThenForce([string[]]$Names) {
    foreach ($name in $Names) {
        $items = Get-Process -Name $name -ErrorAction SilentlyContinue
        foreach ($proc in $items) {
            try {
                if ($proc.MainWindowHandle -ne 0) {
                    [void]$proc.CloseMainWindow()
                    Start-Sleep -Milliseconds 900
                }
                if (-not $proc.HasExited) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                }
            } catch {}
        }
    }
}
Stop-NicelyThenForce -Names @('HiddifyCli','sing-box','xray','v2ray','v2RayTun')
Start-Sleep -Seconds 2
"""
        try:
            module.run_elevated_powershell(script)
            self.log("Запрошен UAC. После подтверждения HiddifyCli будет остановлен.")
        except Exception as exc:
            self.on_error(str(exc))

    def _emit_log(self, message: str) -> None:
        try:
            self.signals.log.emit(message)
        except Exception:
            try:
                self.log(message)
            except Exception:
                pass

    def _refresh_tray_later(self) -> None:
        if not hasattr(self, "update_tray_menu_state"):
            return
        try:
            module.QTimer.singleShot(0, lambda: self.update_tray_menu_state())
        except Exception:
            try:
                self.update_tray_menu_state()
            except Exception:
                pass

    def _ensure_lifecycle_controller(self, cli_path: Path | None = None):
        if VpnLifecycleController is None or VpnPaths is None:
            return None

        manager_data = Path(module.APP_DIR)
        if cli_path is None:
            cli_path = repair_cli_setting(module)
        if cli_path is None:
            cli_path = manager_data / RUNTIME_DIR_NAME / "HiddifyCli.exe"
        cli_path = Path(cli_path)

        paths = VpnPaths(
            manager_data=manager_data,
            runtime_dir=cli_path.parent,
            cli_path=cli_path,
            scripts_dir=manager_data / "scripts",
        )

        def set_ui_state(_state, message: str) -> None:
            _emit_log(self, message)
            _refresh_tray_later(self)

        def on_validation(result) -> None:
            _emit_log(
                self,
                "validate: "
                f"ok={result.ok}, state={getattr(result, 'state', '')}, "
                f"process={result.process_ok}, adapter={result.adapter_ok}, "
                f"route={result.route_ok}, dns={result.dns_ok}, "
                f"youtube_dns={result.youtube_dns_ok}, ip_changed={result.ip_changed} | "
                f"{result.reason}",
            )
            if result.ok and save_last_good_selector is not None:
                selected = str(self.settings.get("current_selected_outbound", "")).strip()
                if selected:
                    try:
                        save_last_good_selector(Path(module.SETTINGS_FILE), self.settings, selected)
                    except Exception as exc:
                        _emit_log(self, f"Sticky selector save skipped: {exc}")

        lifecycle = getattr(self, "lifecycle", None)
        if lifecycle is None:
            lifecycle = VpnLifecycleController(
                paths=paths,
                log=lambda message: _emit_log(self, message),
                set_ui_state=set_ui_state,
                on_validation=on_validation,
                use_scheduled_task=bool(self.settings.get("use_elevated_task", True)),
            )
            self.lifecycle = lifecycle
        else:
            lifecycle.paths = paths
            lifecycle.use_scheduled_task = bool(self.settings.get("use_elevated_task", True))

        return lifecycle

    def patched_start_profile_clicked_lifecycle(self, profile_path, title):
        if VpnLifecycleController is None:
            return patched_start_profile_clicked(self, profile_path, title)

        profile_path = Path(profile_path)
        if not profile_path.exists():
            module.QMessageBox.warning(self, "Профиль не собран", "Сначала нажми «Собрать два профиля».")
            return

        try:
            cli_path = self.current_cli_path()
            config = module.load_json(profile_path)
            is_global_profile = profile_path.resolve() == Path(module.GLOBAL_CONFIG).resolve()
            log_filename = "global_vpn_box.log" if is_global_profile else "geo_ru_box.log"

            selector_settings = dict(self.settings)
            combo_selector = ""
            if hasattr(self, "selector_combo") and self.selector_combo.isEnabled():
                combo_selector = self.selector_combo.currentText().strip()
                if combo_selector and "собери" not in combo_selector.lower():
                    selector_settings["last_good_outbound"] = combo_selector

            if normalize_selector_sticky is not None:
                selected = normalize_selector_sticky(config, selector_settings)
            else:
                selected = combo_selector or str(self.settings.get("selected_selector", "balance")).strip() or "balance"

            module.normalize_profile_config(
                config,
                requested_selector=selected,
                global_profile=is_global_profile,
                log_filename=log_filename,
            )
            tailscale_excludes = apply_tailscale_compat_to_config(config, module)
            module.save_json(profile_path, config)

            self.settings["selector_policy"] = "sticky"
            self.settings["selected_selector"] = selected
            self.settings["current_selected_outbound"] = selected
            module.write_settings(self.settings)

            self.log(f"Sticky selector выбран: {selected}")
            self.log("Tailscale coexist: исключаю из Hiddify TUN routes: " + ", ".join(tailscale_excludes))

            if not is_global_profile:
                statuses = normalize_geo_profile_rule_sets(module, profile_path, allow_download=False)
                for line in format_ruleset_statuses(statuses):
                    self.log(line)

            lifecycle = _ensure_lifecycle_controller(self, cli_path)
            if lifecycle is None:
                return patched_start_profile_clicked(self, profile_path, title)

            lifecycle.connect(profile_path, title)
            if hasattr(self, "tray_message"):
                self.tray_message("Hiddify TUN Manager", f"Подключение: {title}")
            _refresh_tray_later(self)
        except Exception as exc:
            self.on_error(f"Профиль не прошёл подготовку к запуску: {exc}")

    def patched_stop_vpn_clicked_lifecycle(self):
        if VpnLifecycleController is None:
            return patched_stop_vpn_clicked(self)
        try:
            lifecycle = _ensure_lifecycle_controller(self)
            if lifecycle is None:
                return patched_stop_vpn_clicked(self)
            lifecycle.disconnect()
            if hasattr(self, "tray_message"):
                self.tray_message("Hiddify TUN Manager", "Отключение...")
            _refresh_tray_later(self)
        except Exception as exc:
            self.on_error(str(exc))

    def patched_validate_vpn_after_start(self, public_ip_before, start_id=None):
        if start_id is None:
            start_id = getattr(self, "_vpn_start_id", None)
        cancel_event = getattr(self, "_vpn_cancel_event", None)

        def finish_current_start() -> None:
            try:
                self.signals.start_finished.emit()
            finally:
                lock = getattr(self, "_vpn_launch_lock", None)
                if lock is not None:
                    try:
                        lock.release()
                    except RuntimeError:
                        pass

        def current_start_id():
            return getattr(self, "_vpn_start_id", None)

        def run() -> None:
            try:
                result = validate_vpn_state_machine(
                    module,
                    public_ip_before,
                    module.LOG_DIR,
                    timeout_seconds=90,
                    poll_interval_seconds=2.0,
                    start_id=start_id,
                    current_start_id=current_start_id,
                    cancel_event=cancel_event,
                )

                if start_id is not None and start_id != current_start_id():
                    self.signals.log.emit(f"Start #{start_id}: stale validation result ignored.")
                    return

                ip_before = result.public_ip_before or "?"
                ip_after = result.public_ip_after or "?"
                if result.ok:
                    self.signals.log.emit(
                        f"Start #{start_id}: VPN работает | IP: {ip_before} -> {ip_after} | {result.reason}"
                    )
                else:
                    self.signals.log.emit(
                        "Start #"
                        f"{start_id}: VPN не поднялся | process={result.process_ok}, "
                        f"adapter={result.adapter_ok}, route={result.route_ok}, "
                        f"dns={result.dns_ok}, youtube_dns={result.youtube_dns_ok}, "
                        f"ip_changed={result.ip_changed} | {result.reason}"
                    )
            finally:
                finish_current_start()

        threading.Thread(target=run, daemon=True, name=f"vpn-validate-{start_id}").start()

    def _auto_start_vpn_if_needed(self):
        settings = _read_settings_safely(module)
        if not settings.get("autostart"):
            return
        if "--minimized" not in sys.argv:
            return
        try:
            if module.hiddify_process_exists() and module.route_goes_through_tun(
                module.get_tun_adapters(), module.get_default_like_routes()
            ):
                self.log("Автозапуск: VPN уже поднят.")
                return
        except Exception:
            pass

        profile = module.GLOBAL_CONFIG if module.GLOBAL_CONFIG.exists() else module.GEO_CONFIG
        if not profile.exists():
            self.log("Автозапуск: профили ещё не собраны, VPN не стартовал автоматически.")
            return

        self.log("Автозапуск: поднимаю TUN VPN после входа в Windows.")
        self.start_profile_clicked(profile, "Глобальный VPN" if profile == module.GLOBAL_CONFIG else "Гео VPN")

    def patched_init(self):
        ensure_portable_hiddify_runtime(module)
        repair_cli_setting(module)
        original_init(self)
        self.settings.setdefault("update_subscription_on_launch", True)
        self.settings.setdefault("use_elevated_task", True)
        self.settings.setdefault("selector_policy", "sticky")
        self.settings.setdefault("preferred_selector", "balance")
        module.write_settings(self.settings)
        try:
            cli = repair_cli_setting(module)
            if cli is not None and hasattr(self, "cli_edit"):
                self.cli_edit.setText(str(cli))
        except Exception:
            pass
        try:
            if self.settings.get("autostart"):
                module.set_autostart(True)
        except Exception as exc:
            try:
                self.log(f"Автозапуск: не удалось синхронизировать задачу Windows: {exc}")
            except Exception:
                pass
        try:
            _ensure_lifecycle_controller(self)
        except Exception as exc:
            try:
                self.log(f"Lifecycle controller не инициализирован: {exc}")
            except Exception:
                pass
        try:
            self.GLOBAL_CONFIG = module.GLOBAL_CONFIG
            self.GEO_CONFIG = module.GEO_CONFIG
            if hasattr(self, "create_tray_menu"):
                self.create_tray_menu()
        except Exception as exc:
            try:
                self.log(f"Tray menu не инициализирован: {exc}")
            except Exception:
                pass
        try:
            module.QTimer.singleShot(2500, lambda: _update_subscription_on_launch(self))
        except Exception:
            pass

    module.find_hiddify_cli = patched_find_hiddify_cli
    module.ensure_tun = patched_ensure_tun
    module.set_autostart = patched_set_autostart
    module.is_autostart_enabled = patched_is_autostart_enabled
    module.run_elevated_powershell = patched_run_elevated_powershell
    module.get_tun_adapters = patched_get_tun_adapters
    module.build_profiles = patched_build_profiles
    module.apply_selector_to_profiles = patched_apply_selector_to_profiles
    module.validate_vpn = patched_validate_vpn
    module.collect_status = patched_collect_status
    module.HiddifyTunManager.__init__ = patched_init
    module.HiddifyTunManager.build_ui = patched_build_ui
    module.HiddifyTunManager.on_done = patched_on_done
    module.HiddifyTunManager.start_profile_clicked = patched_start_profile_clicked_lifecycle
    module.HiddifyTunManager.current_cli_path = patched_current_cli_path
    module.HiddifyTunManager.validate_vpn_after_start = patched_validate_vpn_after_start
    module.HiddifyTunManager.reset_proxy_clicked = patched_reset_proxy_clicked
    module.HiddifyTunManager.stop_vpn_clicked = patched_stop_vpn_clicked_lifecycle
    module.HiddifyTunManager._ensure_lifecycle_controller = _ensure_lifecycle_controller
    if create_tray_menu is not None:
        module.HiddifyTunManager.create_tray_menu = create_tray_menu
        module.HiddifyTunManager.update_tray_menu_state = update_tray_menu_state
        module.HiddifyTunManager.tray_message = tray_message
        module.HiddifyTunManager.on_tray_connect_global = on_tray_connect_global
        module.HiddifyTunManager.on_tray_connect_geo = on_tray_connect_geo
        module.HiddifyTunManager.on_tray_disconnect = on_tray_disconnect
        module.HiddifyTunManager.on_tray_status = on_tray_status
        module.HiddifyTunManager.on_tray_exit = on_tray_exit


def patch_popups(module) -> None:
    original_message_box = module.QMessageBox

    class QuietMessageBox:
        StandardButton = original_message_box.StandardButton

        @staticmethod
        def information(*args, **kwargs):
            return original_message_box.StandardButton.Ok

        @staticmethod
        def warning(*args, **kwargs):
            return original_message_box.StandardButton.Ok

        @staticmethod
        def critical(*args, **kwargs):
            return original_message_box.StandardButton.Ok

        @staticmethod
        def question(*args, **kwargs):
            return original_message_box.question(*args, **kwargs)

    module.QMessageBox = QuietMessageBox

    def quiet_first_run_joke(self) -> None:
        self.settings["first_run_joke_seen"] = True
        module.write_settings(self.settings)

    def quiet_hide_to_tray(self) -> None:
        if not self.tray_icon:
            self.showMinimized()
            return
        self.hide()
        self.tray_notice_shown = True

    module.HiddifyTunManager.show_first_run_joke = quiet_first_run_joke
    module.HiddifyTunManager.hide_to_tray = quiet_hide_to_tray


_original = load_original_module()
patch_runtime_compat(_original)
patch_popups(_original)


def main() -> int:
    return _original.main()


if __name__ == "__main__":
    raise SystemExit(main())
