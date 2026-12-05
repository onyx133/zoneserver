"""Primary snapshots plus a narrowly scoped Shah cache return channel.

The ordinary backup sync remains read-only.  The same restricted SSH key may
also return one validated, credential-free Shah cache to the primary; it can
never edit sources, blocklists, manual entries or arbitrary files.
"""
import hashlib
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import time
from pathlib import PurePosixPath
from . import state

MAX_BYTES = 8 * 1024 * 1024
SHAH_MAX_BYTES = 2 * 1024 * 1024
SHAH_MAX_AGE = 24 * 3600
SHAH_SOURCE = dict(id='shahvpn', name='ShahVPN', url='', enabled=True,
                   refresh_minutes=10, stale_hours=24)
SHAH_RECORD_KEYS = {
    'endpoint', 'validators', 'imported_snapshot', 'managed_provider',
    'allow_plaintext', 'snapshot_label', 'links', 'digest', 'last_attempt',
    'last_success', 'changed_at', 'next_check_at', 'failures', 'status',
    'message',
}


def validate(value):
    if not isinstance(value, dict) or value.get('version') != 1:
        raise ValueError('Invalid replica format')
    for key, count in [('sources', 128), ('blocklist', 10000), ('manual', 1000)]:
        items = value.get(key)
        if not isinstance(items, list) or len(items) > count or any(not isinstance(v, str) or len(v) > 16384 for v in items):
            raise ValueError('Invalid replica list')
    if not isinstance(value.get('created_at'), (int, float)):
        raise ValueError('Invalid replica timestamp')
    if 'api_sources' in value:
        from . import api_sources
        api_sources.validate_items(value['api_sources'])
        cache = value.get('api_source_cache', {})
        ids = {item['id'] for item in value['api_sources']}
        if not isinstance(cache, dict) or set(cache) - ids:
            raise ValueError('Invalid API replica cache')
        for record in cache.values():
            api_sources.validate_record(record)
    return value


def read():
    p = state.STATE_DIR / 'primary-replica.json'
    try:
        if p.stat().st_size > MAX_BYTES:
            return {}
        return validate(json.loads(p.read_text(encoding='utf-8')))
    except (OSError, ValueError, TypeError):
        return {}


def apply(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError('Replica too large')
    value = validate(json.loads(raw))
    previous = read()
    if previous and value['created_at'] < previous['created_at']:
        raise ValueError('Older replica refused')
    # Do not touch sources.json, blocklist.json, manual.json or credentials.
    state._atomic_write(state.STATE_DIR / 'primary-replica.json', json.dumps(value))


def capture():
    from . import api_sources, config, source_store
    cfg = config.load()
    custom, excluded = source_store.read_store()
    items = api_sources.effective(cfg.get('api_sources', []))
    return dict(version=1, created_at=time.time(),
                sources=source_store.effective(cfg.get('sources', []), custom, excluded),
                blocklist=state.load_blocklist(), manual=state.read_manual(),
                api_sources=items, api_source_cache=api_sources.export_cache(items))


def _shah_item(configured):
    from . import api_sources
    items = api_sources.validate_items(configured)
    item = next((row for row in items if row['id'] == 'shahvpn'), None)
    if item != SHAH_SOURCE:
        raise ValueError('Shah source is not configured exactly as managed')
    return item


def validate_shah(value, now=None):
    """Validate the only payload the backup may write back to the primary."""
    from . import api_sources
    from .links import dedup_key, encrypted_tunnel, parse_link

    now = time.time() if now is None else float(now)
    if (not isinstance(value, dict)
            or set(value) != {'version', 'created_at', 'source', 'record'}
            or value.get('version') != 1):
        raise ValueError('Invalid Shah relay format')
    created = value.get('created_at')
    if (type(created) not in (int, float) or not math.isfinite(created)
            or created > now + 300 or created < now - 900):
        raise ValueError('Stale Shah relay envelope')
    source = api_sources.validate_items([value.get('source')])[0]
    if source != SHAH_SOURCE:
        raise ValueError('Invalid Shah relay source')
    record = value.get('record')
    if not isinstance(record, dict) or set(record) != SHAH_RECORD_KEYS:
        raise ValueError('Unexpected Shah relay cache fields')
    record = api_sources.validate_record(record)
    if (record.get('endpoint') != api_sources._endpoint(source)
            or record.get('managed_provider') != 'shah'
            or record.get('imported_snapshot') is not True
            or record.get('allow_plaintext') is not False
            or record.get('validators') != {}
            or record.get('snapshot_label') != 'shah managed provider'):
        raise ValueError('Invalid Shah managed cache')
    if (not isinstance(record.get('digest'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', record['digest'])):
        raise ValueError('Invalid Shah cache digest')
    if record.get('status') not in {
            'ok', 'error', 'rate_limited', 'access_denied'}:
        raise ValueError('Invalid Shah cache status')
    message = record.get('message')
    if (not isinstance(message, str) or not message or len(message) > 160
            or any(ord(char) < 32 for char in message)):
        raise ValueError('Invalid Shah cache message')
    success = record.get('last_success', 0)
    if success <= 0 or success > now + 300 or now - success > SHAH_MAX_AGE:
        raise ValueError('Shah cache is not fresh')
    if (type(record.get('failures')) is not int
            or not 0 <= record['failures'] <= 16
            or record['last_attempt'] > now + 300
            or record['changed_at'] > success
            or record['next_check_at'] > now + 7 * 86400 + 300):
        raise ValueError('Invalid Shah cache schedule')
    links = record.get('links', [])
    if not 3 <= len(links) <= 100:
        raise ValueError('Invalid Shah cache link count')
    seen = set()
    for raw in links:
        node = parse_link(raw)
        try:
            endpoint = ipaddress.ip_address(node.address) if node else None
        except ValueError:
            endpoint = None
        if (node is None or endpoint is None or not endpoint.is_global
                or endpoint.is_multicast or not encrypted_tunnel(node)):
            raise ValueError('Unsafe Shah relay config')
        key = dedup_key(node)
        if key in seen:
            raise ValueError('Duplicate Shah relay config')
        seen.add(key)
    digest = hashlib.sha256('\n'.join(links).encode()).hexdigest()
    if digest != record['digest']:
        raise ValueError('Shah cache digest mismatch')
    return dict(version=1, created_at=float(created), source=source,
                record=dict(record))


def capture_shah(now=None):
    from . import api_sources, config
    cfg = config.load()
    if cfg.get('publisher_role') != 'backup':
        return None
    item = _shah_item(api_sources.effective(cfg.get('api_sources', [])))
    record = api_sources.read_record(item)
    return validate_shah(dict(version=1,
                              created_at=time.time() if now is None else now,
                              source=item, record=record), now=now)


def apply_shah(raw, now=None):
    from . import api_sources, config
    if isinstance(raw, bytes):
        if len(raw) > SHAH_MAX_BYTES:
            raise ValueError('Shah relay is too large')
        raw = raw.decode('utf-8')
    elif not isinstance(raw, str) or len(raw.encode()) > SHAH_MAX_BYTES:
        raise ValueError('Shah relay is too large')
    try:
        value = validate_shah(json.loads(raw), now=now)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('Invalid Shah relay JSON') from None
    cfg = config.load()
    if cfg.get('publisher_role') != 'primary':
        raise ValueError('Shah relay import is primary-only')
    item = _shah_item(cfg.get('api_sources', []))
    previous = api_sources.read_record(item)
    incoming = value['record']
    if (previous.get('last_success', 0) > incoming['last_success']
            or (previous.get('last_success', 0) == incoming['last_success']
                and previous.get('digest')
                and previous.get('digest') != incoming['digest'])):
        raise ValueError('Older Shah cache refused')
    api_sources._save(item, incoming)
    return incoming


def _client_config():
    path = state.ROOT / 'replica-client.json'
    if path.stat().st_size > 16384:
        raise ValueError('Replica client settings are too large')
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict) or set(value) != {'host', 'key', 'known_hosts'}:
        raise ValueError('Invalid replica client settings')
    host = value.get('host')
    if (not isinstance(host, str)
            or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}@[A-Za-z0-9.:-]{1,255}', host)):
        raise ValueError('Invalid replica host')
    for key in ('key', 'known_hosts'):
        path_value = value.get(key)
        if (not isinstance(path_value, str) or len(path_value) > 4096
                or not PurePosixPath(path_value).is_absolute()):
            raise ValueError('Invalid replica client path')
    return value


def push_shah(now=None):
    value = capture_shah(now=now)
    if value is None:
        return False
    cfg = _client_config()
    raw = json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode()
    if len(raw) > SHAH_MAX_BYTES:
        raise ValueError('Shah relay is too large')
    result = subprocess.run([
        'ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8',
        '-oStrictHostKeyChecking=yes',
        '-oUserKnownHostsFile=' + cfg['known_hosts'], '-i', cfg['key'],
        cfg['host'], 'import-shah',
    ], input=raw, capture_output=True, timeout=25, check=True)
    try:
        reply = json.loads(result.stdout)
    except (TypeError, UnicodeError, json.JSONDecodeError):
        raise ValueError('Primary did not acknowledge the Shah relay') from None
    if (not isinstance(reply, dict) or set(reply) != {'ok', 'links'}
            or reply.get('ok') is not True
            or reply.get('links') != len(value['record']['links'])):
        raise ValueError('Primary did not acknowledge the Shah relay')
    return True


def gate(original_command=None):
    command = (os.environ.get('SSH_ORIGINAL_COMMAND', '')
               if original_command is None else original_command)
    if command in ('', 'export'):
        print(json.dumps(validate(capture())))
        return
    if command == 'import-shah':
        raw = sys.stdin.buffer.read(SHAH_MAX_BYTES + 1)
        if len(raw) > SHAH_MAX_BYTES:
            raise ValueError('Shah relay is too large')
        record = apply_shah(raw)
        print(json.dumps({'ok': True, 'links': len(record.get('links', []))}))
        return
    raise ValueError('Replica command is not allowed')


def main():
    if sys.argv[1:] == ['export']:
        print(json.dumps(validate(capture())))
        return
    if sys.argv[1:] == ['gate']:
        gate()
        return
    if sys.argv[1:] == ['push-shah']:
        print('Shah cache relayed' if push_shah() else 'Shah relay skipped')
        return
    cfg = _client_config()
    result = subprocess.run(['ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8',
        '-oStrictHostKeyChecking=yes', '-oUserKnownHostsFile=' + cfg['known_hosts'],
        '-i', cfg['key'], cfg['host']], capture_output=True, timeout=25, check=True)
    apply(result.stdout)
    print('Primary snapshot updated; local backup edits preserved')


if __name__ == '__main__':
    main()
