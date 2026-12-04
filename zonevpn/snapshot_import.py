"""Import a reviewed Kai client capture into an offline API-source cache."""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from . import api_sources, config

MAX_KAI_ROWS = 2_000


def _capture_time(value, field):
    captured = value.get(field)
    if not isinstance(captured, str):
        raise ValueError("KaiVPN snapshot capture time is missing.")
    try:
        parsed = datetime.fromisoformat(captured.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("KaiVPN snapshot capture time is invalid.") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("KaiVPN snapshot capture time must include a timezone.")
    return parsed.timestamp()


def _parse_direct_fetch(value):
    rows = value.get("configs")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_KAI_ROWS:
        raise ValueError("KaiVPN direct-fetch configs are missing or invalid.")
    links = []
    for row in rows:
        if not isinstance(row, dict) or row.get("group") not in ("servers", "splash"):
            raise ValueError("Invalid KaiVPN direct-fetch row.")
        link = row.get("config")
        if not isinstance(link, str) or not link.strip():
            raise ValueError("Invalid KaiVPN direct-fetch config.")
        links.append(link)
    counts = value.get("counts")
    if (not isinstance(counts, dict)
            or any(type(counts.get(key)) is not int for key in ("all", "main", "splash"))):
        raise ValueError("KaiVPN direct-fetch counts are missing or invalid.")
    main = sum(row["group"] == "servers" for row in rows)
    splash = sum(row["group"] == "splash" for row in rows)
    if (counts["all"], counts["main"], counts["splash"]) != (len(rows), main, splash):
        raise ValueError("KaiVPN direct-fetch count does not match configs.")
    return links, _capture_time(value, "fetched_at")


def parse_kai_snapshot(value, *, direct_fetch=False):
    if not isinstance(value, dict):
        raise ValueError("Not a KaiVPN snapshot.")
    if direct_fetch:
        return _parse_direct_fetch(value)
    if value.get("package") != "com.virtupn.kai":
        raise ValueError("Not a KaiVPN snapshot.")
    groups = value.get("groups")
    if isinstance(groups, dict):
        groups = [groups]
    if not isinstance(groups, list) or not 1 <= len(groups) <= 8:
        raise ValueError("KaiVPN snapshot groups are missing or invalid.")
    rows = []
    for group in groups:
        if not isinstance(group, dict):
            raise ValueError("Invalid KaiVPN snapshot group.")
        for key in ("MAIN_SERVERS", "SPLASH_SERVERS"):
            values = group.get(key, [])
            if not isinstance(values, list):
                raise ValueError("Invalid KaiVPN server list.")
            for row in values:
                link = row if isinstance(row, str) else row.get("config") if isinstance(row, dict) else None
                if isinstance(link, str):
                    rows.append(link)
    if not rows:
        raise ValueError("KaiVPN snapshot has no share links.")
    return rows, _capture_time(value, "captured_utc")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Import an offline KaiVPN capture")
    parser.add_argument("path", type=Path)
    parser.add_argument("--source-id", default="kaivpn")
    parser.add_argument("--direct-fetch", action="store_true",
                        help="explicitly accept the reviewed standalone fetcher schema")
    parser.add_argument("--allow-plaintext", action="store_true",
                        help="explicitly admit Kai's VLESS-without-TLS links to quality testing")
    args = parser.parse_args(argv)
    try:
        if args.path.stat().st_size > api_sources.MAX_CACHE_BYTES:
            raise ValueError("Snapshot file is too large.")
        value = json.loads(args.path.read_text(encoding="utf-8"))
        raw_links, captured_at = parse_kai_snapshot(value, direct_fetch=args.direct_fetch)
        cfg = config.load()
        item = next((s for s in api_sources.effective(cfg.get("api_sources", []))
                     if s["id"] == args.source_id), None)
        if item is None:
            raise ValueError("Configured API source was not found.")
        capture_label = (f"KaiVPN {value['version']} capture"
                         if value.get("version") else "KaiVPN direct-fetch capture")
        record = api_sources.import_snapshot(
            item, raw_links, captured_at,
            label=capture_label,
            allow_plaintext=args.allow_plaintext,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(str(exc)) from None
    print(json.dumps({
        "ok": True, "source_id": item["id"], "links": len(record["links"]),
        "captured_at": record["last_success"],
        "allow_plaintext": record["allow_plaintext"],
    }, separators=(",", ":")))


if __name__ == "__main__":
    main()
