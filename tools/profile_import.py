"""Offline quarantine importer for publicly shared VPN profiles.

Never publishes or changes live sources. The external decoder must be built
from reviewed source; no downloads, shell commands or decoded code are executed.
"""
from __future__ import annotations
import argparse, hashlib, ipaddress, json, os, re, subprocess, sys, tempfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zonevpn.links import parse_link, dedup_key

MAX_INPUT = 2 * 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
SUPPORTED = {'.npvt', '.npvs', '.nm', '.dark', '.hat', '.ehi', '.tls', '.happ', '.bpf', '.slip'}
LINK = re.compile(r'(?:vless|vmess|trojan|ss)://[^\s<>"\x27]+')

def public_host(host):
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return bool(re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', host)) and '.' in host and not host.lower().endswith(('.local', '.localhost', '.internal'))

def extract(text):
    if len(text.encode('utf-8')) > MAX_OUTPUT:
        raise ValueError('decoded output exceeds limit')
    accepted, rejected, seen = [], [], set()
    for raw in LINK.findall(text):
        if len(raw) > 16384:
            rejected.append('oversized link'); continue
        try:
            q = parse_qs(urlsplit(raw).query)
            # The current app/server parser does not preserve these options.
            if any('ech' in k.lower() for k in q) or q.get('type', ['tcp'])[0] in ('xhttp', 'splithttp', 'httpupgrade', 'quic'):
                rejected.append('requires unsupported transport/TLS options'); continue
            if any(q.get(k, ['0'])[0].lower() in ('1','true') for k in ('allowInsecure','insecure','skip-cert-verify')):
                rejected.append('requires disabled TLS certificate verification'); continue
            node = parse_link(raw)
            if node is None or not public_host(node.address) or not 1 <= node.port <= 65535:
                rejected.append('invalid or non-public endpoint'); continue
            key = dedup_key(node)
            if key in seen: continue
            seen.add(key); accepted.append(raw)
        except (ValueError, TypeError, KeyError):
            rejected.append('malformed link')
    # Complex JSON may contain DNS, ECH, routing or dependent outbounds.
    # Do not flatten it into share links and silently change its semantics.
    complex_json = False
    if not accepted:
        for marker in ('{', '['):
            at=text.find(marker)
            if at >= 0:
                try:
                    obj,_=json.JSONDecoder().raw_decode(text[at:])
                    complex_json=isinstance(obj,(dict,list));break
                except ValueError: pass
    return {'links':accepted,'rejected':rejected,'custom_json_requires_review':complex_json}

def import_file(source:Path, decoder:Path, output:Path):
    if source.suffix.lower() not in SUPPORTED or not source.is_file() or source.stat().st_size > MAX_INPUT:
        raise ValueError('unsupported or oversized profile')
    data=source.read_bytes()
    with tempfile.TemporaryDirectory(prefix='zonevpn-profile-') as td:
        result=Path(td)/'decoded.txt'
        env=dict(os.environ, GOMEMLIMIT='256MiB', GOMAXPROCS='2')
        done=subprocess.run([str(decoder.resolve()),str(source.resolve()),str(result)],
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                            timeout=20,env=env,check=False)
        if done.returncode or not result.is_file() or result.stat().st_size > MAX_OUTPUT:
            raise ValueError('decoder failed, unsupported container or password required')
        report=extract(result.read_text(encoding='utf-8'))
    report.update(input_sha256=hashlib.sha256(data).hexdigest(),source=source.name,
                  status='quarantined_not_network_verified',published=False)
    output.parent.mkdir(parents=True,exist_ok=True)
    # Exclusive creation prevents accidentally overwriting an earlier audit.
    with output.open('x',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=False,indent=2)
    return len(report['links'])

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input',type=Path);parser.add_argument('output',type=Path)
    parser.add_argument('--decoder',required=True,type=Path)
    args=parser.parse_args()
    try:print(json.dumps({'quarantined_links':import_file(args.input,args.decoder,args.output),'published':False}))
    except (ValueError,OSError,subprocess.TimeoutExpired) as exc:
        print(json.dumps({'error':str(exc),'published':False}));sys.exit(1)
