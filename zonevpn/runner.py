"""One full cycle: collect -> test -> geo-annotate -> rename -> publish."""

from __future__ import annotations

import collections
import logging
import os
import time
from datetime import datetime, timezone
from typing import Optional, List

from . import config as cfgmod
from . import api_sources, edge, gist, links, sign, sources, state, replica
from .geo import GeoResolver
from .links import ParsedConfig
from .reliability import Reliability
from .rename import build_output, node_suffix
from .tester import Tester

log = logging.getLogger("zonevpn.runner")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dedupe_candidates(*groups):
    seen, result = set(), []
    for group in groups:
        for node in group:
            key = links.dedup_key(node)
            if key not in seen:
                seen.add(key)
                result.append(node)
    return result


def _transport_allowed(node):
    """Keep the encrypted-only default; allow only an explicitly approved
    offline snapshot to reach the normal quality tests."""
    return links.encrypted_tunnel(node) or node.extra.get("allow_plaintext_source") is True


def _progress(phase: str, active: bool = True, **extra) -> None:
    """Write the live cycle progress the dashboard polls. Best-effort."""
    try:
        state.write_progress({"phase": phase, "active": active,
                              "updated_at": _now_iso(), **extra})
    except Exception:
        pass


def _merge_manual(configs: List[ParsedConfig]) -> List[ParsedConfig]:
    """Append operator-added servers (from the dashboard) and flag them so the
    scheduler prioritizes them. Publication still requires every quality check."""
    manual = list(dict.fromkeys(state.read_manual() + replica.read().get('manual', [])))
    if not manual:
        return configs
    manual_keys = set()
    parsed_manual: List[ParsedConfig] = []
    for raw in manual:
        parsed = links.parse_link(raw)
        if parsed is None:
            continue
        parsed.manual = True
        parsed_manual.append(parsed)
        manual_keys.add(links.dedup_key(parsed))

    # Flag any already-collected config that the operator also pinned.
    for c in configs:
        if links.dedup_key(c) in manual_keys:
            c.manual = True

    seen = {links.dedup_key(c) for c in configs}
    added = 0
    for parsed in parsed_manual:
        if links.dedup_key(parsed) in seen:
            continue
        seen.add(links.dedup_key(parsed))
        configs.append(parsed)
        added += 1
    if added:
        log.info("manual servers: added %d from the dashboard", added)
    return configs


async def run_cycle(cfg: dict, xray_path: str, geo: GeoResolver) -> bool:
    t0 = time.monotonic()
    test_cfg = cfg.get("test", {})

    # allowInsecure in TLS outbounds (needs an xray build that still supports it)
    links.ALLOW_INSECURE = bool(test_cfg.get("tls_allow_insecure", False))

    # Concurrency knobs, surfaced to the dashboard as the active "threads".
    threads = {
        "parallel_batches": int(test_cfg.get("parallel_batches", 4)),
        "measure_concurrency": int(test_cfg.get("measure_concurrency", 32)),
        "batch_size": int(test_cfg.get("batch_size", 100)),
    }

    # 1. collect
    _progress("collecting", threads=threads)
    configs = await sources.collect(cfg.get("sources", []))
    api_configs = await api_sources.collect(cfg.get("api_sources", []))
    # Fresh API credentials win if another subscription repeats that endpoint.
    configs = _dedupe_candidates(api_configs, configs)
    if cfg.get("publisher_role") == "backup":
        relayed = edge.publish_telegram_sources(cfg, configs)
        log.info("public Telegram relay %s", "updated" if relayed else "unchanged")
    configs = _merge_manual(configs)
    before = len(configs)
    plaintext_opt_in = sum(
        1 for c in configs
        if not links.encrypted_tunnel(c) and c.extra.get("allow_plaintext_source") is True)
    configs = [c for c in configs if _transport_allowed(c)]
    if len(configs) < before:
        log.info("transport encryption: excluded %d of %d candidates",
                 before - len(configs), before)
    if plaintext_opt_in:
        log.warning("transport encryption: testing %d explicitly approved snapshot candidate(s) without TLS/Reality",
                    plaintext_opt_in)
    if not configs:
        log.warning("no configs collected; skipping cycle")
        _progress("idle", active=False)
        return False
    collected = len(configs)

    # 1b. drop anything the operator deleted from the dashboard (by address:port)
    blocked = set(state.load_blocklist()) | set(replica.read().get('blocklist', []))
    if blocked:
        before = len(configs)
        configs = [c for c in configs
                   if state.block_key(c.address, c.port) not in blocked]
        if before != len(configs):
            log.info("blocklist: dropped %d server(s)", before - len(configs))

    # 1c. Skip what this xray build is already known to refuse. Cheap: no
    # process, just a set lookup, and it keeps the sift below down to whatever
    # is genuinely new since the last cycle.
    build = _xray_build(xray_path)
    rejects = state.read_rejects(build)
    if rejects:
        before = len(configs)
        configs = [c for c in configs if links.fingerprint(c) not in rejects]
        if before != len(configs):
            log.info("skipping %d config(s) this xray build cannot load",
                     before - len(configs))

    # 1d. ...and what the APP's core cannot load. See `_app_core`.
    app_core = _app_core(cfg)
    app_build = f"app:{_xray_build(app_core)}" if app_core else ""
    app_rejects = state.read_rejects(app_build, kind="app") if app_core else set()
    if app_rejects:
        before = len(configs)
        configs = [c for c in configs if links.fingerprint(c) not in app_rejects]
        if before != len(configs):
            log.info("skipping %d config(s) the app's xray cannot load",
                     before - len(configs))

    pool = configs
    configs = _select_for_testing(test_cfg, configs)

    tester = Tester(xray_path, test_cfg)

    # 2. optional TCP pre-filter (OFF by default now — it falsely drops working
    # CDN/domain-fronted configs; testing everything via xray yields more).
    if test_cfg.get("tcp_prefilter", False):
        _progress("prefilter", threads=threads, collected=collected)
        before = len(configs)
        configs = await tester.tcp_prefilter(
            configs,
            timeout=float(test_cfg.get("tcp_timeout", 3)),
            concurrency=int(test_cfg.get("tcp_concurrency", 256)),
        )
        log.info("tcp prefilter: %d -> %d reachable (%.1fs)",
                 before, len(configs), time.monotonic() - t0)
        if not configs:
            log.warning("nothing reachable over TCP; skipping cycle")
            _progress("idle", active=False)
            return False
    reachable = len(configs)

    # 3. real-delay test through xray (live progress -> dashboard)
    def _on_test_progress(snap: dict) -> None:
        _progress("testing", threads=threads, collected=collected,
                  reachable=reachable, **snap)

    # 2b. One bad config poisons a whole batch of 64, so find them with xray's
    # own validator before any of them cost a process start. See [Tester.sift].
    _progress("sifting", threads=threads, collected=collected,
              reachable=reachable)
    configs, unparseable = await tester.sift(configs)
    if unparseable:
        log.info("xray rejects %d of the selected config(s); remembering them",
                 len(unparseable))
        rejects |= {links.fingerprint(c) for c in unparseable}
    if rejects:
        # Forget fingerprints the sources no longer carry, so the file cannot
        # grow without bound.
        live = {links.fingerprint(c) for c in pool}
        try:
            state.write_rejects(build, rejects & live)
        except Exception:
            log.exception("failed to save the xray reject list (non-fatal)")
    if app_core and configs:
        configs, app_unloadable = await tester.sift(configs, xray_path=app_core)
        if app_unloadable:
            log.info("the app's xray rejects %d more config(s); remembering them",
                     len(app_unloadable))
            app_rejects |= {links.fingerprint(c) for c in app_unloadable}
        if app_rejects:
            live = {links.fingerprint(c) for c in pool}
            try:
                state.write_rejects(app_build, app_rejects & live, kind="app")
            except Exception:
                log.exception("failed to save the app-core reject list (non-fatal)")
    if not configs:
        log.warning("nothing left to test after sifting; skipping cycle")
        _progress("idle", active=False)
        return False
    reachable = len(configs)

    _progress("testing", threads=threads, collected=collected,
              reachable=reachable, tested=0, total=reachable, alive=0, recent=[])
    alive = await tester.run(configs, progress_cb=_on_test_progress)
    log.info("alive after testing: %d / %d (%.1fs)",
             len(alive), reachable, time.monotonic() - t0)
    if tester.filtered_out:
        # Worth its own line even when it is not fatal: these were fast and
        # healthy and could not reach anything blocked, so they are the
        # difference between what the tunnel test found and what ships. If this
        # number ever approaches the whole survivor list, suspect the check.
        log.info("censorship check rejected %d healthy config(s)",
                 len(tester.filtered_out))
    seen = getattr(tester, "payload_seen", 0)
    if isinstance(seen, int) and seen:
        # The number that says what the list is really worth today.
        log.info("payload check: %d of %d survivors delivered a whole file on "
                 "one connection", tester.payload_ok, seen)
        # Which sources and which kinds of server they came from: the only
        # basis there is for adding a source or dropping one, now that
        # "alive" is known to mean so little.
        for c in alive:
            if c.extra.get("carries"):
                stream = c.outbound.get("streamSettings", {}) if isinstance(c.outbound, dict) else {}
                log.info("  carries: %s %s/%s/%s %d ms  from %s",
                         c.country or "??", c.protocol,
                         stream.get("network", "-"), stream.get("security", "-"),
                         c.ping, c.extra.get("src", "?"))
    _log_source_yield(configs, alive)
    if not alive:
        log.warning("no config passed the test; not publishing")
        _progress("idle", active=False)
        return False

    # 3b. fold this cycle's result into each endpoint's short history, then
    # refuse to publish the ones that keep letting users down.
    #
    # The test is a snapshot and these nodes are not stable at that timescale:
    # one that passes now and dies in four minutes still reaches a user as a
    # working server. A node has to earn its place over several cycles before
    # the score is allowed to reject it, so newly discovered ones are never
    # locked out.
    alive = _apply_reliability(cfg, configs, alive, pool)
    if not alive:
        log.warning("nothing passed the reliability bar; not publishing")
        _progress("idle", active=False)
        return False

    # 4. publish only genuinely fast servers (real delay under the threshold) —
    # Manual additions receive the same quality checks as collected nodes.
    publish_max_ping = int(test_cfg.get("publish_max_ping", 800) or 0)
    if publish_max_ping > 0:
        before = len(alive)
        # A server that delivers a whole file is worth more at 900 ms than
        # ten that stall are at 100: it is not dropped for being slow to
        # answer.
        alive = [c for c in alive
                 if 0 < c.ping <= publish_max_ping or c.extra.get("carries")]
        log.info("fast filter (<=%dms): %d -> %d", publish_max_ping, before, len(alive))
        if not alive:
            log.warning("no server under %dms; not publishing", publish_max_ping)
            _progress("idle", active=False)
            return False

    # 5. geo annotate. Prefer the REAL exit country learned through the tunnel
    # (tester._annotate_exit). For the rest, geolocate the measured exit IP when
    # we have one (accurate), else the front address (a CDN address geos wrong).
    need_geo = [c for c in alive if not c.country]
    if need_geo:
        cc_map = await geo.annotate([(c.exit_ip or c.address) for c in need_geo])
        for c in need_geo:
            c.country = cc_map.get(c.exit_ip or c.address, "")

    # 5b. Drop servers whose REAL exit is a country we never offer: Iran,
    # because a tunnel that exits inside the user's own filtered network is not
    # a way out of it, and Israel, at the owner's request - most users are in
    # Iran, where an Israeli exit costs their trust and can cost them more. The
    # app applies the same rule to its cache and to exits it learns itself.
    excluded = {cc.upper() for cc in test_cfg.get("exclude_exit_countries", ["IR", "IL"])}
    before = len(alive)
    dropped = collections.Counter(
        (c.country or "").upper() for c in alive
        if (c.country or "").upper() in excluded)
    alive = [c for c in alive if (c.country or "").upper() not in excluded]
    if before != len(alive):
        log.info("dropped %d server(s) by exit country: %s",
                 before - len(alive), dict(dropped))
    if not alive:
        log.warning("every server exits in an excluded country; not publishing")
        _progress("idle", active=False)
        return False

    # 6. trim. Manual servers and managed API providers are explicit operator
    # choices, so a busy public-source cycle must never push their healthy
    # configs out of the published/standby list.
    max_out = int(test_cfg.get("max_output", 0) or 0)
    if max_out and len(alive) > max_out:
        alive = _cap_output(
            alive, max_out, int(test_cfg.get("min_per_country", 0) or 0))

    # 6b. What phones saw. Reorders, and past a clear threshold removes, what
    # this box alone would have published. See zonevpn/edge.py.
    alive = _apply_field_reports(cfg, test_cfg, alive)
    if not alive:
        log.warning("nothing left after field reports; not publishing")
        _progress("idle", active=False)
        return False

    # Final order: proven first, then by real delay.
    #
    # Sorting on latency alone is what put the least reliable servers at the top
    # of the user's list: the fastest nodes are the nearest ones, and the
    # nearest ones are the most likely to be locally throttled. A node with a
    # track record and 200 ms beats an unknown at 90 ms.
    #
    # And ahead of both: the servers through which one connection delivered a
    # real file this cycle (`Tester._carries_payload`). Everything else in the
    # ordering is built from checks a stalling server passes.
    alive.sort(key=lambda c: (
        0 if c.extra.get("carries") else 1,
        -_combined_score(c),
        c.ping if c.ping and c.ping > 0 else 10 ** 9,
    ))

    # 7. build payload + publish
    _progress("publishing", threads=threads, collected=collected,
              reachable=reachable, alive=len(alive))
    payload = build_output(alive, cfg.get("name_prefix", "zone-vpn"))
    # Where else the app may fetch this list, and where it reports to — inside
    # the signed payload, so both can move to new addresses without an app
    # update, and no mirror can point the app anywhere the signer did not.
    mirrors = [u for u in [edge.list_url(cfg)] + list(cfg.get("mirror_urls") or [])
               if isinstance(u, str) and u.startswith("https://")]
    if mirrors:
        payload["mirrors"] = mirrors
    if edge.report_url(cfg):
        payload["report_url"] = edge.report_url(cfg)
    sign_key = sign.load_private_key(cfg)  # None unless configured -> opt-in
    content = gist.render(payload, bool(cfg.get("gist_base64", True)), sign_key)
    backup = cfg.get("publisher_role") == "backup"
    # Keep tested candidates warm while healthy Iran remains authoritative.
    # The worker also fences the final PUT atomically if Iran recovers here.
    if backup:
        state._atomic_write(state.STATE_DIR / "standby-list.txt", content)
        prepared = edge.prepare_standby(cfg, content)
        log.info("private standby candidate %s", "prepared" if prepared else "not prepared")
    if backup and not edge.may_publish(cfg):
        log.info("backup standby: %d tested candidates; primary publication has priority", len(alive))
        _progress("standby", active=False, ready=len(alive), duration_s=round(time.monotonic() - t0, 1))
        return False
    ok = False if backup else gist.update_gist(
        cfg["github_token"], cfg["gist_id"], cfg["gist_filename"], content)
    if edge.list_url(cfg):
        mirrored = edge.publish_list(cfg, content)
        log.info("edge mirror %s", "updated" if mirrored else "NOT updated")
        if backup:
            ok = mirrored
    state._atomic_write(state.STATE_DIR / "signed-list.txt", content)
    if sign_key:
        log.info("payload signed (Ed25519) before publish")
    if ok:
        log.info("published %d configs to %s %s (%.1fs total)",
                 payload["count"], "backup" if backup else "gist",
                 edge.list_url(cfg) if backup else cfg["gist_id"], time.monotonic() - t0)
    else:
        log.error("list publication failed")

    # 8. snapshot local state for the dashboard (decoded list + stats)
    _write_state(alive, payload, ok, bool(sign_key),
                 bool(cfg.get("gist_base64", True)), time.monotonic() - t0)
    _progress("idle", active=False, published=payload.get("count", len(alive)),
              duration_s=round(time.monotonic() - t0, 1))
    return ok


def _app_core(cfg: dict) -> Optional[str]:
    """The xray build the app ships, if it is installed here.

    ## Why the collector needs a second xray

    The app's core is whatever `flutter_v2ray` bundles - Xray 25.3.6, from
    March 2025 - while this collector tests with 25.12.8. Nine months of
    features sit between them: a config written for the newer core (VLESS
    encryption, the newer XHTTP options) passes every test here, is published
    as a working server, and is refused by the phone's core before it dials
    anything. From the user's side that is a server that "does not respond",
    and the connect flow moves on - one more of the "slow to connect, keeps
    switching" failures that were never on the network at all.

    So every config is also validated with the app's own build, and one it
    refuses is never published. Validation only (`run -test`): the tunnel test
    itself stays on the newer core, which the collector needs for
    `allowInsecure`.

    Off, with a warning, when the binary is missing - the collector keeps
    working exactly as before.
    """
    path = (cfg.get("test") or {}).get("app_core_xray") or cfg.get("app_core_xray")
    if not path:
        return None
    if not os.path.isabs(path):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), path)
    if not os.path.isfile(path):
        log.warning("app core xray not found at %s; publishing without the "
                    "app-parity check", path)
        return None
    return path


def _xray_build(xray_path: str) -> str:
    """An identity for the xray binary, without running it.

    Size and mtime are enough to notice an upgrade, which is all this is for:
    the reject list is only valid for the build that produced it.
    """
    try:
        st = os.stat(xray_path)
        return f"{st.st_size}:{int(st.st_mtime)}"
    except OSError:
        return "unknown"


def _select_for_testing(test_cfg: dict,
                        configs: List[ParsedConfig]) -> List[ParsedConfig]:
    """Which of the pool to test this cycle, when it is too big to finish.

    Cycle time is the freshness of the published list: these nodes die in
    minutes, so a list rebuilt every twenty is half wrong by the time the app
    reads it. On a 2-core box the pool outgrew the interval, and the old answer
    here - `configs[:limit]` - was the worst one available, because it tested
    the same prefix every cycle and never looked at the rest at all.

    Three groups, in order of what they are worth:

      * current published nodes and candidates with a track record first.
        That is the published list and its near misses, it is small (tens), and
        re-verifying it is the whole job - a server that stopped working has to
        leave the list quickly.
      * then whole sources, best first, until half the budget is spent. A
        source's worth is how many of the endpoints it offers have ever proved
        themselves, and measured over six cycles that ratio spans two orders of
        magnitude: one repo ran at 20% and another returned nothing from 12989
        tested endpoints. Splitting the budget evenly across the pool spends
        almost all of it on the second kind. The first plain rotation did
        exactly that and tested 3 of the best source's 24 configs.
      * and a rotating window over everything left, so the warehouses are still
        swept and a new source can still prove itself - just not at the cost of
        the list.

    Sources nothing has ever come from are ordered smallest first, so a new
    small repo gets a full trial within a cycle or two instead of waiting for
    the rotation to reach it.
    """
    rel = Reliability.load(int(test_cfg.get("reliability_window", 6) or 6))

    def proved(c: ParsedConfig) -> bool:
        key = state.block_key(c.address, c.port)
        return rel.samples(key) > 0 and rel.score(key) > 0

    def operator_priority(c: ParsedConfig) -> bool:
        return c.manual or c.extra.get("operator_snapshot") is True

    proven: List[ParsedConfig] = []
    by_src: dict = {}
    for c in configs:
        if operator_priority(c) or proved(c):
            # Marked before anything else, including the early return below:
            # the tester gives these a second chance if they do not answer,
            # and that is worth doing whether or not the pool needs trimming.
            c.extra["priority"] = True
            proven.append(c)
        else:
            by_src.setdefault(c.extra.get("src", "?"), []).append(c)

    limit = int(test_cfg.get("max_configs_to_test", 0) or 0)
    if not limit or len(configs) <= limit:
        return configs

    # A growing history must not turn a configured cycle budget into an
    # unbounded sweep. Reserve room for discovery, retain current output first,
    # and rotate the remaining previously successful candidates.
    proven_budget = max(1, limit * 3 // 4)
    if len(proven) > proven_budget:
        published = {s.get("block_key") for s in state.read_servers()}
        current = [c for c in proven
                   if operator_priority(c) or state.block_key(c.address, c.port) in published]
        current = current[:proven_budget]
        selected_ids = {id(c) for c in current}
        historical = [c for c in proven if id(c) not in selected_ids]
        if historical:
            offset = state.read_cursor() % len(historical)
            rotated = historical[offset:] + historical[:offset]
            current += rotated[:proven_budget - len(current)]
        selected_ids = {id(c) for c in current}
        for c in proven:
            if id(c) not in selected_ids:
                by_src.setdefault(c.extra.get("src", "?"), []).append(c)
        proven = current

    budget = limit - len(proven)
    if not by_src or budget <= 0:
        log.info("testing %d known-good config(s) only; the pool is %d",
                 len(proven), len(configs))
        return proven

    # What each source has been worth: proven endpoints per endpoint offered.
    earned: dict = {}
    for c in proven:
        src = c.extra.get("src", "?")
        earned[src] = earned.get(src, 0) + 1
    def worth(src: str) -> tuple:
        offered = len(by_src[src]) + earned.get(src, 0)
        rate = earned.get(src, 0) / offered
        # Unproven sources tie at 0; prefer the small ones, they are cheap to
        # settle either way.
        return (-rate, len(by_src[src]))

    ranked = sorted(by_src, key=worth)

    whole: List[ParsedConfig] = []
    guaranteed = budget // 2
    taken = []
    for src in ranked:
        group = by_src[src]
        if len(whole) + len(group) > guaranteed:
            # Skip rather than stop: a big source should not block the smaller
            # ones behind it out of the guarantee. It still gets swept below.
            continue
        whole.extend(group)
        taken.append(src)
    for src in taken:
        del by_src[src]

    rest = [c for src in ranked if src in by_src for c in by_src[src]]
    take = max(0, budget - len(whole))
    window: List[ParsedConfig] = []
    if rest and take:
        cursor = state.read_cursor() % len(rest)
        window = rest[cursor:cursor + take]
        if len(window) < take:                     # wrap around the end
            window += rest[:take - len(window)]
        state.write_cursor((cursor + len(window)) % len(rest))

    log.info("testing %d of %d: %d proven + %d from %d source(s) that produce "
             "+ %d rotating of %d",
             len(proven) + len(whole) + len(window), len(configs),
             len(proven), len(whole), len(taken),
             len(window), len(rest))
    return proven + whole + window


def _log_source_yield(tested: List[ParsedConfig],
                      alive: List[ParsedConfig]) -> None:
    """Report what each source was worth this cycle.

    Raw link counts say nothing: these repositories copy from each other, and
    the biggest of them can contribute nothing the pool does not already have.
    What is worth knowing is how many *working* servers a source is the origin
    of, which is the only basis on which to add or drop one. Credit goes to the
    source that listed an endpoint first (see [sources.collect]).
    """
    if not tested:
        return
    total: dict = {}
    won: dict = {}
    for c in tested:
        src = c.extra.get("src", "?")
        total[src] = total.get(src, 0) + 1
    for c in alive:
        src = c.extra.get("src", "?")
        won[src] = won.get(src, 0) + 1
    rows = sorted(total.items(), key=lambda kv: (-won.get(kv[0], 0), -kv[1]))
    for src, n in rows:
        log.info("source yield: %5d alive / %5d tested  %s",
                 won.get(src, 0), n, src)


def _apply_field_reports(cfg: dict, test_cfg: dict,
                         alive: List[ParsedConfig]) -> List[ParsedConfig]:
    """Fold in what phones reported, and drop what fails on them.

    A node that passes here and keeps failing for real users is exactly the
    gap between a datacenter and a mobile network, and nothing on this box can
    see it. With enough reports (`field_min_attempts`) and a success rate
    below `field_drop_below`, it is not published, including manual additions.
    Everything else just carries its field rate into the sort.

    ## A connect that crawled counts as an attempt that did not succeed

    Phones report a fourth outcome, "sl": the tunnel came up, carried, and
    could not deliver 72 KB on one connection. Every test on this box is a few
    bytes, so it cannot see that at all - on 2026-11-11 the phone found that
    nearly everything published stalled after its first forty kilobytes, and
    this box had passed all of it. Such a connect goes into the denominator
    and not the numerator, so a server that only ever crawls is dropped by the
    same rule as one that never carries.

    ## Never down to nothing

    A phone on a bad network of its own sees every server crawl, and reports
    exactly that. So the reports may reorder the whole list, but they may not
    empty it: at least `field_keep_min` servers are published, the best of
    the dropped ones by field rate making up the number. A short list of the
    least bad servers is something the app can still work with; no list is not.
    """
    stats = edge.field_stats(cfg, hours=int(test_cfg.get("field_hours", 6) or 6))
    if not stats:
        return alive
    min_attempts = int(test_cfg.get("field_min_attempts", 8) or 8)
    drop_below = float(test_cfg.get("field_drop_below", 0.1) or 0.0)
    keep_min = int(test_cfg.get("field_keep_min", 8) or 0)
    kept, dropped, joined = [], [], 0
    for c in alive:
        s = stats.get(node_suffix(c))
        if s:
            joined += 1
            rate = edge.field_rate(s)
            if rate is not None:
                c.extra["field"] = rate
            attempts = edge.attempts(s)
            if (attempts >= min_attempts
                    and s["ok"] / attempts < drop_below):
                dropped.append((c, s))
                continue
        kept.append(c)

    spared = []
    if len(kept) < keep_min and dropped:
        dropped.sort(key=lambda pair: -float(pair[0].extra.get("field") or 0.0))
        need = keep_min - len(kept)
        spared, dropped = dropped[:need], dropped[need:]
        kept.extend(c for c, _ in spared)

    log.info("field reports: %d of %d published servers have data; "
             "dropped %d that fail on phones%s", joined, len(alive), len(dropped),
             f"; kept {len(spared)} of the failing so the list is not empty"
             if spared else "")
    for c, s in dropped:
        log.info("  field-dropped %s %s:%s  ok=%d sl=%d hs=%d vf=%d",
                 c.country or "??", c.address, c.port,
                 s["ok"], s.get("sl", 0), s["hs"], s["vf"])
    return kept


def _combined_score(c: ParsedConfig) -> float:
    """This box's track record, blended with the field's when there is one.

    The field gets the larger share: it is measured where the users are.
    """
    rel = _reliability_of(c)
    field = c.extra.get("field")
    if field is None:
        return rel
    return 0.4 * rel + 0.6 * float(field)


def _reliability_of(c: ParsedConfig) -> float:
    """The score stashed on the config in [_apply_reliability]."""
    try:
        return float(c.extra.get("reliability", 1.0))
    except (TypeError, ValueError):
        return 1.0


def _apply_reliability(cfg: dict, tested: List[ParsedConfig],
                       alive: List[ParsedConfig],
                       pool: List[ParsedConfig]) -> List[ParsedConfig]:
    """Record this cycle's outcome per endpoint and drop the chronic failures.

    Every config that went into the test is recorded, not just the survivors —
    a failure is the more informative half of the history.
    """
    test_cfg = cfg.get("test", {})
    window = int(test_cfg.get("reliability_window", 6) or 6)
    min_score = float(test_cfg.get("min_reliability", 0.5) or 0)
    min_samples = int(test_cfg.get("reliability_min_samples", 3) or 3)

    rel = Reliability.load(window)
    passed = {state.block_key(c.address, c.port) for c in alive}
    # Several credentials/transports can share an endpoint. They are one
    # observation of this cycle, not multiple cycles of reliability history.
    tested_keys = {state.block_key(c.address, c.port) for c in tested}
    for key in tested_keys:
        rel.record(key, key in passed)

    kept: List[ParsedConfig] = []
    dropped = 0
    for c in alive:
        key = state.block_key(c.address, c.port)
        score = rel.score(key)
        c.extra["reliability"] = round(score, 3)
        c.extra["reliability_samples"] = rel.samples(key)
        # A server that delivered a whole file this cycle is published
        # whatever its record says. The record is built from the small checks,
        # and the first time the payload pass found a server that carries -
        # one of 37 - this filter threw it away for having failed those.
        if (min_score <= 0 or c.extra.get("carries")
                or rel.is_trusted(key, min_score, min_samples)):
            kept.append(c)
        else:
            dropped += 1
    if dropped:
        log.info("reliability filter (>=%.0f%% of last %d cycles): dropped %d",
                 min_score * 100, window, dropped)

    # Prune against the WHOLE pool, not this cycle's slice. With rotation on,
    # most endpoints are not tested in any given cycle, and pruning to the
    # slice would throw away the history of everything that was not - which is
    # exactly the history the rotation depends on to know what is proven.
    rel.prune(state.block_key(c.address, c.port) for c in pool)
    try:
        rel.save()
    except Exception:
        log.exception("failed to save reliability history (non-fatal)")
    return kept


def _write_state(final: List[ParsedConfig], payload: dict, ok: bool,
                 signed: bool, base64_encoded: bool, duration_s: float) -> None:
    """Persist a decoded snapshot so the dashboard can show readable rows and
    offer per-server delete (the gist itself is base64/obfuscated)."""
    try:
        servers = []
        for parsed, item in zip(final, payload.get("configs", [])):
            row = {**item,
                            "exit_ip": parsed.exit_ip,
                            "tcp_ping": parsed.tcp_ping,
                            "reliability": parsed.extra.get("reliability"),
                            "kbps": parsed.extra.get("kbps"),
                            "front": f"{parsed.address}:{parsed.port}",
                            "block_key": state.block_key(parsed.address, parsed.port)}
            source = str(parsed.extra.get("src", ""))
            if source.startswith("API:"):
                row["source"] = source[4:]
            servers.append(row)
        state.write_servers(servers)
        state.write_status({
            "updated_at": payload.get("updated_at"),
            "count": payload.get("count", len(servers)),
            "published_ok": ok,
            "signed": signed,
            "base64": base64_encoded,
            "duration_s": round(duration_s, 1),
        })
    except Exception:
        log.exception("failed to write dashboard state (non-fatal)")


def _trim(alive: List[ParsedConfig], max_out: int, min_per_country: int) -> List[ParsedConfig]:
    """Keep the fastest configs, optionally guaranteeing a few per country for variety."""
    alive.sort(key=lambda c: c.ping)
    if min_per_country <= 0:
        return alive[:max_out]

    per: dict[str, int] = {}
    primary, overflow = [], []
    for c in alive:
        cc = c.country or "??"
        if per.get(cc, 0) < min_per_country:
            per[cc] = per.get(cc, 0) + 1
            primary.append(c)
        else:
            overflow.append(c)
    result = (primary + overflow)[:max_out]
    result.sort(key=lambda c: c.ping)
    return result


def _cap_output(alive: List[ParsedConfig], max_out: int,
                min_per_country: int) -> List[ParsedConfig]:
    """Apply the public-source cap without evicting explicit managed inputs."""
    pinned = [c for c in alive if c.manual or
              str(c.extra.get("src", "")).startswith("API:")]
    pinned_ids = {id(c) for c in pinned}
    ordinary = [c for c in alive if id(c) not in pinned_ids]
    keep = max(0, max_out - len(pinned))
    return pinned + _trim(ordinary, keep, min_per_country)
