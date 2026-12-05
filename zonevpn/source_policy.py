"""Measured source policy shared by primary and backup deployments.

The Iran primary excludes sources that repeatedly consumed a large test budget
without producing a usable endpoint.  Sources that are poor or unreachable
from Iran but productive in Finland live only in the backup's local custom
overlay, because the ordinary backup source list is inherited from the primary
replica.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from . import source_store


RETIRED_SOURCES = (
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector_Py/main/sub/Mix/mix.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/merged.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/HEAD/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/HEAD/sub/sub_merge.txt",
)

BACKUP_ONLY_SOURCES = (
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/drmikecrypto/PulseConfigs/main/features/reality.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
    "https://raw.githubusercontent.com/thealiiakbarii-ai/VCC/main/configs/reality.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/Mikasa8051/v2ray-sub/main/nekoray_sub.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
)


@dataclass(frozen=True)
class PolicyResult:
    configured: list[str]
    custom: list[str]
    excluded: list[str]


@dataclass(frozen=True)
class ApplyResult:
    changed: bool
    role: str
    configured_count: int
    custom_count: int
    excluded_count: int


def _normalized_unique(values: Iterable[str]) -> list[str]:
    result = []
    for value in values:
        normalized = source_store.normalize_url(value)
        if normalized not in result:
            result.append(normalized)
    return result


def apply_policy(role: str, configured: Iterable[str], custom: Iterable[str],
                 excluded: Iterable[str]) -> PolicyResult:
    if role not in ("primary", "backup"):
        raise ValueError("publisher_role must be primary or backup")
    configured = _normalized_unique(configured)
    custom = _normalized_unique(custom)
    excluded = _normalized_unique(excluded)
    retired = set(RETIRED_SOURCES)
    backup_only = set(BACKUP_ONLY_SOURCES)
    managed = retired | backup_only

    # Keep policy sources out of the replicated primary list.  The backup adds
    # its productive-only-in-Finland set back through its local custom overlay.
    configured = [url for url in configured if url not in managed]
    custom = [url for url in custom if url not in managed]
    excluded = [url for url in excluded if url not in backup_only]

    if role == "backup":
        custom.extend(url for url in BACKUP_ONLY_SOURCES if url not in custom)
        excluded.extend(url for url in RETIRED_SOURCES if url not in excluded)
    else:
        excluded.extend(url for url in RETIRED_SOURCES + BACKUP_ONLY_SOURCES
                        if url not in excluded)

    if len(configured) > source_store.MAX_SOURCES:
        raise ValueError("Configured source limit exceeded")
    if len(custom) > source_store.MAX_CUSTOM:
        raise ValueError("Custom source limit exceeded")
    if len(excluded) > source_store.MAX_SOURCES:
        raise ValueError("Excluded source limit exceeded")

    return PolicyResult(configured, custom, excluded)


def _read_store(path: Path) -> tuple[list[str], list[str]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], []
    if isinstance(value, list):
        return value, []
    if (not isinstance(value, dict) or value.get("version") != 2
            or not isinstance(value.get("custom"), list)
            or not isinstance(value.get("excluded"), list)):
        raise ValueError("Invalid sources.json schema")
    return value["custom"], value["excluded"]


def _atomic_json(path: Path, value: object) -> bool:
    encoded = (json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode()
    try:
        if path.read_bytes() == encoded:
            return False
        previous = path.stat()
    except FileNotFoundError:
        previous = None
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        mode = stat.S_IMODE(previous.st_mode) if previous else 0o600
        os.fchmod(fd, mode)
        if previous and hasattr(os, "fchown"):
            os.fchown(fd, previous.st_uid, previous.st_gid)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        fd = -1
        os.replace(temporary, path)
        return True
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def apply_files(config_path: Path, store_path: Path) -> ApplyResult:
    config_path, store_path = Path(config_path), Path(store_path)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or not isinstance(config.get("sources"), list):
        raise ValueError("Invalid config.json sources")
    role = config.get("publisher_role", "primary")
    custom, excluded = _read_store(store_path)
    policy = apply_policy(role, config["sources"], custom, excluded)
    config["sources"] = policy.configured
    changed_config = _atomic_json(config_path, config)
    changed_store = _atomic_json(store_path, {
        "version": 2,
        "custom": policy.custom,
        "excluded": policy.excluded,
    })
    return ApplyResult(changed_config or changed_store, role,
                       len(policy.configured), len(policy.custom),
                       len(policy.excluded))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply measured source policy")
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    parser.add_argument("--store", type=Path,
                        default=Path("state") / "sources.json")
    args = parser.parse_args(argv)
    result = apply_files(args.config, args.store)
    print(json.dumps({
        "ok": True,
        "changed": result.changed,
        "role": result.role,
        "configured": result.configured_count,
        "custom": result.custom_count,
        "excluded": result.excluded_count,
    }, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
