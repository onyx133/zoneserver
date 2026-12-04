"""The Cloudflare edge worker (edge/src/index.js): list mirror and field reports.

## Why the collector needs to hear from phones

Every test here runs from one datacenter in Iran. Users are on mobile
networks that filter differently, and on 2026-09-22 the difference was
measured rather than assumed: a whole fleet of Shadowsocks servers passed
every test on this box and could not resolve a single name on a phone. The
app now reports what each connect attempt and each background check saw; this
module reads those reports back, and the runner lets them reorder — and, past
a clear threshold, remove — what it publishes.

Both keys live in files next to config.json (`.edge-publish-key`,
`.edge-read-key`, written by edge/deploy.sh via scp). Everything here is
best effort: an unreachable edge never stops a cycle.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional

from . import state

log = logging.getLogger("zonevpn.edge")

ROOT = Path(__file__).resolve().parent.parent


# Cloudflare answers Python's default User-Agent ("Python-urllib/3.x") with a
# 403 before the worker ever runs — bot protection, not our code. Measured from
# this box: same URL, 403 with that agent, 200 with this one.
_UA = "zoneserver/1.0"


def _key(cfg: dict, name: str) -> Optional[str]:
    path = cfg.get(f"edge_{name}_key_file") or f".edge-{name}-key"
    p = Path(path) if os.path.isabs(path) else ROOT / path
    try:
        value = p.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def _base(cfg: dict) -> Optional[str]:
    url = (cfg.get("edge_url") or "").strip().rstrip("/")
    return url or None


def list_url(cfg: dict) -> Optional[str]:
    """Where the app can read the signed list from this mirror."""
    base = _base(cfg)
    lane = "b" if cfg.get("publisher_role") == "backup" else "l"
    return f"{base}/v1/{lane}" if base else None


def report_url(cfg: dict) -> Optional[str]:
    """Where the app sends its field reports."""
    base = _base(cfg)
    return f"{base}/v1/r" if base else None


def _remember_publication(cfg, decision):
    value = {k: decision.get(k) for k in (
        "policy", "active", "backup_allowed", "reason", "primary_updated_ms",
        "backup_updated_ms", "primary_max_age_seconds", "retry_after_seconds")}
    value.update(local_role=cfg.get("publisher_role", "primary"), observed_at=time.time())
    value["mode"] = "active" if value["backup_allowed"] else "standby"
    try:
        state._atomic_write(state.STATE_DIR / "publication.json", json.dumps(value))
    except OSError:
        log.warning("Could not save publication decision")
    return value


def may_publish(cfg):
    """The edge arbitrates backup publication; unknown state is standby.

    This is an optimization before sending a list. The edge repeats the
    check atomically at PUT time, fencing a primary recovery during testing.
    """
    if cfg.get("publisher_role") != "backup":
        return True
    base, key = _base(cfg), _key(cfg, "publish")
    decision = dict(backup_allowed=False, active="unknown", reason="arbiter_unavailable")
    if base and key:
        req = urllib.request.Request(base + "/v1/p", headers={
            "Authorization": f"Bearer {key}", "User-Agent": _UA})
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                raw = response.read(8193)
                if len(raw) > 8192:
                    raise ValueError("Oversized publication decision")
                current = json.loads(raw)
                if current.get("policy") != "primary-first-v1" or type(current.get("backup_allowed")) is not bool:
                    raise ValueError("Unknown publication policy")
                decision = current
        except Exception as exc:
            log.warning("Publication arbiter unavailable: %s", type(exc).__name__)
    _remember_publication(cfg, decision)
    return decision.get("backup_allowed") is True


def prepare_standby(cfg, content):
    """Store signed, tested readiness privately; this does not activate backup.

    The edge can atomically promote this candidate on the first read after a
    primary outage, without waiting for Finland's next long testing cycle.
    """
    base, key = _base(cfg), _key(cfg, "publish")
    if cfg.get("publisher_role") != "backup" or not base or not key:
        return False
    req = urllib.request.Request(base + "/v1/c", data=content.encode(), method="PUT",
        headers={"Authorization": f"Bearer {key}", "User-Agent": _UA,
                 "Content-Type": "text/plain; charset=utf-8"})
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            return response.status == 200
    except Exception as exc:
        log.warning("Private standby preparation failed: %s", type(exc).__name__)
        return False


def publish_list(cfg: dict, content: str) -> bool:
    """Write the exact bytes the gist got to the mirror."""
    base, key = _base(cfg), _key(cfg, "publish")
    if not base or not key:
        return False
    req = urllib.request.Request(
        list_url(cfg), data=content.encode("utf-8"), method="PUT",
        headers={"Authorization": f"Bearer {key}",
                 "Content-Type": "text/plain; charset=utf-8",
                 "User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as exc:
        if cfg.get("publisher_role") == "backup" and exc.code == 409:
            try:
                current = json.loads(exc.read(8192))
                if current.get("policy") == "primary-first-v1":
                    _remember_publication(cfg, current)
            except (ValueError, TypeError):
                pass
            log.info("Backup publication fenced by the shared authority")
            return False
        log.warning("edge mirror publish failed: HTTP %s", exc.code)
        return False
    except Exception as exc:
        log.warning("edge mirror publish failed: %s", exc)
        return False


def publish_telegram_sources(cfg: dict, configs) -> bool:
    """Relay only public Telegram source links; the primary tests them again."""
    if cfg.get("publisher_role") != "backup":
        return False
    base, key = _base(cfg), _key(cfg, "publish")
    raw = list(dict.fromkeys(c.raw for c in configs
               if c.extra.get("src", "").startswith("t.me/")))[:4096]
    content = "\n".join(raw).encode("utf-8")
    if not base or not key or not raw or len(content) > 1024 * 1024:
        return False
    req = urllib.request.Request(base + "/v1/t", data=content, method="PUT",
        headers={"Authorization": f"Bearer {key}", "User-Agent": _UA,
                 "Content-Type": "text/plain; charset=utf-8"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception as exc:
        log.warning("Telegram relay unavailable: %s", type(exc).__name__)
        return False


def field_stats(cfg: dict, hours: int = 6, cc: str = "IR") -> Dict[str, dict]:
    """Per-node totals of what phones saw in the last [hours], all networks.

    {suffix: {"ok", "hs", "vf", "sl", "pok", "pfail", "ms_sum", "ms_n",
    "cell_ok", "cell_n"}}. Empty on any failure. "sl" is absent from a worker
    that predates it, and reads as 0.
    """
    base, key = _base(cfg), _key(cfg, "read")
    if not base or not key:
        return {}
    req = urllib.request.Request(
        f"{base}/v1/s?hours={int(hours)}&cc={cc}",
        headers={"Authorization": f"Bearer {key}", "User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        log.warning("edge field stats unavailable: %s", exc)
        return {}
    out: Dict[str, dict] = {}
    for row in data.get("nodes") or []:
        node = row.get("node")
        if not isinstance(node, str):
            continue
        agg = out.setdefault(node, {k: 0 for k in (
            "ok", "hs", "vf", "sl", "pok", "pfail", "ms_sum", "ms_n",
            "cell_ok", "cell_n")})
        for k in ("ok", "hs", "vf", "sl", "pok", "pfail", "ms_sum", "ms_n"):
            agg[k] += int(row.get(k) or 0)
        if row.get("net") == "cell":
            agg["cell_ok"] += int(row.get("ok") or 0)
            agg["cell_n"] += sum(int(row.get(k) or 0) for k in ("ok", "hs", "vf", "sl"))
    return out


def attempts(stats: dict) -> int:
    """Real connects phones made through this node, whatever came of them."""
    return stats["ok"] + stats["hs"] + stats["vf"] + stats.get("sl", 0)


# What a connect that carried too little is worth beside one that worked.
# Not nothing: the server was reachable and did pass traffic, which a dead one
# does not. Far from full: nothing the user wanted to do could be done on it.
SLOW_CREDIT = 0.25

# With this many real connects on record, they decide the rate by themselves.
CONNECTS_DECIDE = 3


def field_rate(stats: dict) -> Optional[float]:
    """How often this node worked for real users, smoothed; None without data.

    Real connects count fully and background checks half: a check through a
    throwaway core is good evidence that a node carries, but it is not the
    tunnel the user actually gets. The +1/+2 keeps one unlucky report from
    reading as 0% or one lucky one as 100%.

    ## Why background checks stop counting once there are real connects

    A background check asks a server for an empty reply and nothing else.
    Measured on 2026-11-11: servers on which every connection stalled after
    its first forty kilobytes passed that check every time, from every phone,
    every two minutes - so a server no user could open a page through carried
    dozens of "it works" for each "it crawled", and ranked near the top. Once
    phones have actually connected through a node, that is the evidence, and
    the checks only speak for nodes nobody has connected through yet.
    """
    tried = attempts(stats)
    proofs = stats["pok"] + stats["pfail"]
    if tried + proofs < 3:
        return None
    good = stats["ok"] + SLOW_CREDIT * stats.get("sl", 0)
    if tried >= CONNECTS_DECIDE:
        return (good + 1.0) / (tried + 2.0)
    good += 0.5 * stats["pok"]
    total = tried + 0.5 * proofs
    return (good + 1.0) / (total + 2.0)
