from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROXY_OUTBOUND_TYPES = {
    "vless", "vmess", "trojan", "hysteria", "hysteria2", "shadowsocks", "tuic", "wireguard", "ssh", "http", "socks"
}
BAD_OUTBOUND_TYPES = {"direct", "block", "dns"}
BALANCER_TYPES = {"balancer", "loadbalance"}


def outbounds_by_tag(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(o.get("tag")): o
        for o in config.get("outbounds", [])
        if isinstance(o, dict) and o.get("tag")
    }


def find_selector(config: dict[str, Any]) -> dict[str, Any] | None:
    selectors = [
        o for o in config.get("outbounds", [])
        if isinstance(o, dict) and o.get("type") == "selector"
    ]
    for tag in ("select", "proxy"):
        for selector in selectors:
            if selector.get("tag") == tag:
                return selector
    return selectors[0] if selectors else None


def selector_outbounds(selector: dict[str, Any]) -> list[str]:
    values = selector.get("outbounds")
    if not isinstance(values, list):
        return []
    return [str(x) for x in values if isinstance(x, str) and x]


def usable_outbound(tag: str, by_tag: dict[str, dict[str, Any]]) -> bool:
    outbound = by_tag.get(tag)
    if not outbound:
        return False
    return str(outbound.get("type", "")).lower() not in BAD_OUTBOUND_TYPES


def health_failed(settings: dict[str, Any], tag: str) -> bool:
    health = settings.get("outbound_health", {})
    if not isinstance(health, dict):
        return False
    item = health.get(tag, {})
    if not isinstance(item, dict):
        return False
    return bool(item.get("failed"))


def ensure_balancer_strategy(config: dict[str, Any]) -> None:
    for outbound in config.get("outbounds", []):
        if not isinstance(outbound, dict):
            continue
        typ = str(outbound.get("type", "")).lower()
        tag = str(outbound.get("tag", ""))
        if typ not in BALANCER_TYPES:
            continue
        strategy = outbound.get("strategy")
        if strategy:
            continue
        if tag == "balance":
            outbound["strategy"] = "round-robin"
        elif tag == "lowest":
            outbound["strategy"] = "lowest-delay"


def choose_sticky_selector(config: dict[str, Any], settings: dict[str, Any]) -> str:
    ensure_balancer_strategy(config)
    selector = find_selector(config)
    if not selector:
        raise ValueError("В профиле нет selector outbound")

    by_tag = outbounds_by_tag(config)
    candidates = selector_outbounds(selector)

    last_good = str(settings.get("last_good_outbound", "")).strip()
    if last_good in candidates and usable_outbound(last_good, by_tag) and not health_failed(settings, last_good):
        return last_good

    for tag in ("auto", "lowest"):
        outbound = by_tag.get(tag)
        if tag in candidates and outbound and str(outbound.get("type", "")).lower() in {"urltest", "selector"}:
            if not health_failed(settings, tag):
                return tag

    balance = by_tag.get("balance")
    if "balance" in candidates and balance and str(balance.get("type", "")).lower() in BALANCER_TYPES:
        if str(balance.get("strategy", "")).strip() in {"round-robin", "random"}:
            if not health_failed(settings, "balance"):
                return "balance"

    for tag in candidates:
        outbound = by_tag.get(tag)
        if not outbound:
            continue
        if str(outbound.get("type", "")).lower() in PROXY_OUTBOUND_TYPES and not health_failed(settings, tag):
            return tag

    for tag in candidates:
        if usable_outbound(tag, by_tag):
            return tag

    raise ValueError("Selector не содержит пригодный outbound")


def normalize_selector_sticky(config: dict[str, Any], settings: dict[str, Any]) -> str:
    selected = choose_sticky_selector(config, settings)
    selector = find_selector(config)
    if not selector:
        raise ValueError("В профиле нет selector outbound")
    selector["default"] = selected
    selector["interrupt_exist_connections"] = False
    ensure_balancer_strategy(config)
    return selected


def save_last_good_selector(settings_path: Path, settings: dict[str, Any], selected: str) -> None:
    settings["selector_policy"] = "sticky"
    settings["last_good_outbound"] = selected
    settings["last_good_checked_at"] = datetime.now(timezone.utc).isoformat()
    tmp = settings_path.with_suffix(settings_path.suffix + ".tmp")
    tmp.write_text(json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(settings_path)
