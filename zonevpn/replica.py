"""Read-only primary snapshots; backup edits remain a separate local overlay."""
import json
import subprocess
import sys
import time
from . import state

MAX_BYTES = 8 * 1024 * 1024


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


def main():
    if sys.argv[1:] == ['export']:
        print(json.dumps(validate(capture())))
        return
    cfg = json.loads((state.ROOT / 'replica-client.json').read_text())
    result = subprocess.run(['ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8',
        '-oStrictHostKeyChecking=yes', '-oUserKnownHostsFile=' + cfg['known_hosts'],
        '-i', cfg['key'], cfg['host']], capture_output=True, timeout=25, check=True)
    apply(result.stdout)
    print('Primary snapshot updated; local backup edits preserved')


if __name__ == '__main__':
    main()
