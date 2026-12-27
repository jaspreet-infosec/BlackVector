"""Bounded local diagnostics and user-supplied assessment evidence.
No remote port sweeps, external reconnaissance orchestration or command options.
"""
import csv
import datetime as dt
import errno
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import psutil

MAX_FILE = 2 * 1024 * 1024
MAX_ROWS = 10000


def result(title, columns, rows, note, source):
    rows = list(rows)
    if len(rows) > MAX_ROWS:
        rows = rows[:MAX_ROWS]
        note += ' Display limited to 10,000 rows.'
    return {'title': title, 'columns': list(columns),
            'rows': [[str(v) for v in row] for row in rows], 'note': note,
            'source': source, 'timestamp': dt.datetime.now(dt.timezone.utc).isoformat()}


def read_evidence(path):
    if not path:
        raise ValueError('Choose an evidence file first.')
    with Path(path).open('rb') as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError('Evidence files are limited to 2 MiB.')
    return data


def hostname(text):
    name = text.strip().rstrip('.').encode('idna').decode('ascii').lower()
    if len(name) > 253 or '.' not in name or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in name.split('.')):
        raise ValueError('Enter one valid DNS name, not a URL, wildcard or range.')
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError('Enter a DNS name rather than an IP address.')


def loopback_ping():
    binary = shutil.which('ping')
    if not binary:
        raise RuntimeError('ping is not installed or not on PATH.')
    args = [binary, '-n', '1', '-w', '1500', '127.0.0.1'] if sys.platform == 'win32' else [binary, '-c', '1', '127.0.0.1']
    proc = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=4)
    return result('Loopback ping', ['Check', 'Value'], [('Destination', '127.0.0.1'), ('Exit code', proc.returncode), ('Output', (proc.stdout or proc.stderr).strip()[:4000])], 'Checks the local IP stack only. A failed ping is not proof a host is offline.', 'Local ping')


def local_tcp(port_text):
    if not re.fullmatch(r'[0-9]{1,5}', port_text.strip()) or not 1 <= int(port_text) <= 65535:
        raise ValueError('Enter one TCP port from 1 to 65535.')
    port = int(port_text)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        try:
            code = sock.connect_ex(('127.0.0.1', port))
            state = 'Open' if code == 0 else 'Closed / refused' if code in (errno.ECONNREFUSED, 10061) else f'Indeterminate (socket error {code})'
        except (TimeoutError, OSError) as exc:
            state = 'Indeterminate: ' + str(exc)
    return result('Local TCP check', ['Address', 'Port', 'Protocol', 'State'], [('127.0.0.1', port, 'TCP', state)], 'A single loopback connection only; does not test external reachability.', 'Local socket connection')


def local_ports(protocol='All'):
    rows = []
    kind = {'All': 'inet', 'TCP': 'tcp', 'UDP': 'udp'}[protocol]
    for c in psutil.net_connections(kind=kind):
        if not c.laddr:
            continue
        tcp = c.type == socket.SOCK_STREAM
        if tcp and c.status != psutil.CONN_LISTEN:
            continue
        if not tcp and c.type != socket.SOCK_DGRAM:
            continue
        rows.append((c.laddr[0], c.laddr[1], 'TCP' if tcp else 'UDP', 'Listening' if tcp else 'Bound (not reachability-tested)', c.pid if c.pid is not None else 'Unavailable'))
    return result('Local port inventory', ['Local IP', 'Port', 'Protocol', 'State', 'PID'], sorted(set(rows), key=lambda x: (x[2], x[1], x[0], str(x[4]))), 'Lists OS-reported bindings across the port range. Permissions may hide entries. An unlisted port is not proven closed; UDP binding is not proof of reachability.', 'Local OS socket table')


def network_info():
    rows = []
    stats = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        status = stats.get(name)
        for a in addresses:
            if a.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            rows.append((name, 'IPv4' if a.family == socket.AF_INET else 'IPv6', a.address, a.netmask or 'Unavailable', 'Up' if status and status.isup else 'Down' if status else 'Unknown', status.mtu if status else 'Unavailable'))
    return result('Local network information', ['Interface', 'Family', 'Address', 'Netmask', 'State', 'MTU'], rows, 'Local addresses and interface state; no discovery of other devices.', 'Local OS interfaces')


def dns_records(domain, record='All'):
    name = hostname(domain)
    import dns.resolver
    import dns.exception
    resolver = dns.resolver.Resolver(); resolver.timeout = 1.5; resolver.lifetime = 2.5
    types = ('A', 'AAAA', 'NS', 'MX', 'SOA', 'CAA', 'TXT', 'CNAME') if record == 'All' else (record,)
    if not set(types).issubset({'A','AAAA','NS','MX','SOA','CAA','TXT','CNAME'}):
        raise ValueError('Unsupported DNS record type.')
    rows = []
    for kind in types:
        try:
            answer = resolver.resolve(name + '.', kind, search=False)
            for r in answer:
                rows.append((kind, str(answer.rrset.ttl), r.to_text()[:4000]))
        except dns.resolver.NXDOMAIN:
            rows.append((kind, '—', 'Name does not exist (resolver response)')); break
        except dns.resolver.NoAnswer:
            rows.append((kind, '—', 'No answer for this record type'))
        except dns.exception.DNSException as exc:
            rows.append((kind, '—', 'Unavailable: ' + type(exc).__name__))
    return result('DNS records: ' + name, ['Type', 'TTL (s)', 'Value'], rows, 'Queries only the entered DNS name through the configured resolver. No brute-force or subdomain discovery.', 'Configured DNS resolver')


def ip_details(value, geo_path=None):
    ip = ipaddress.ip_address(value.strip())
    rows = [('Address', ip), ('Version', ip.version), ('Global', ip.is_global), ('Private / non-global classification', ip.is_private), ('Loopback', ip.is_loopback), ('Link-local', ip.is_link_local), ('Multicast', ip.is_multicast), ('Reverse DNS name (not queried)', ip.reverse_pointer)]
    rows.append(('GeoIP', 'No matching local database entry' if geo_path else 'No database selected'))
    if geo_path:
        records = csv.DictReader(read_evidence(geo_path).decode('utf-8-sig').splitlines())
        if not records.fieldnames or not {'network','country','city'}.issubset(records.fieldnames):
            raise ValueError('GeoIP CSV needs network,country,city columns.')
        matches = []
        for r in records:
            network = ipaddress.ip_network(r['network'], strict=True)
            if network.version == ip.version and ip in network:
                matches.append((network.prefixlen, r))
        if matches:
            _, row = max(matches, key=lambda item: item[0]); rows[-1] = ('GeoIP country', row['country']); rows.append(('GeoIP city', row['city']))
    return result('IP address information', ['Property', 'Value'], rows, 'GeoIP is approximate network-level data from your supplied CSV; it is not a person’s location. No external lookup.', 'Python IP classification / optional local CSV')


def nmap_evidence(path):
    data = read_evidence(path)
    # Standard Nmap XML may contain a simple doctype; no external entities or DTDs.
    data = re.sub(br'<!DOCTYPE\s+nmaprun\s*>', b'', data, flags=re.I)
    if re.search(br'<!\s*(DOCTYPE|ENTITY)', data, re.I) or b'\x00' in data:
        raise ValueError('Unsupported XML declaration or encoding.')
    root = ET.fromstring(data)
    if root.tag != 'nmaprun':
        raise ValueError('Expected Nmap XML evidence.')
    rows = []
    for host in root.findall('host'):
        address = next((a.get('addr','') for a in host.findall('address') if a.get('addrtype') in ('ipv4','ipv6')), 'Unknown')
        for port in host.findall('./ports/port'):
            state = port.find('state'); service = port.find('service')
            rows.append((address, port.get('protocol',''), port.get('portid',''), state.get('state','Unknown') if state is not None else 'Unknown', service.get('name','') if service is not None else '', ' '.join(service.get(k,'') for k in ('product','version')).strip() if service is not None else '', state.get('reason','') if state is not None else ''))
        for extra in host.findall('./ports/extraports'):
            rows.append((address, '—', extra.get('count','?')+' aggregated', extra.get('state','Unknown'), '', '', 'Individual ports not present in evidence'))
    modes = ', '.join(s.get('type','unknown') for s in root.findall('scaninfo')) or 'Not recorded'
    return result('Imported Nmap port evidence', ['Host', 'Protocol', 'Port / count', 'State', 'Service', 'Product / version', 'Reason'], rows, 'Reported states are preserved, including filtered and open|filtered. Scan type: '+modes+'. Imported evidence is not a new or independently verified scan.', 'User-supplied Nmap XML')


class PageMetadata(HTMLParser):
    def __init__(self):
        super().__init__(); self.generators=[]
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'meta' and (attrs.get('name') or '').casefold() == 'generator':
            self.generators.append((attrs.get('content') or '')[:300])


def web_evidence(path):
    data = read_evidence(path).decode('utf-8-sig', errors='replace')
    rows = []
    if Path(path).suffix.lower() == '.json':
        obj = json.loads(data)
        tech = obj.get('technologies', []) if isinstance(obj, dict) else obj
        if not isinstance(tech, list):
            raise ValueError('Expected a technologies list in the JSON export.')
        for item in tech:
            if isinstance(item, dict) and isinstance(item.get('name'), str):
                rows.append((item['name'][:300], str(item.get('version') or 'Not reported')[:200], 'Imported technology detection', str(item.get('confidence','Not reported'))[:100]))
    else:
        # Header exports are treated as text only; cookies and auth headers are never displayed.
        header_pattern = re.compile(r'^(server|x-powered-by|via|x-generator|content-type):\s*([^\r\n]{1,500})\r?$', re.I | re.M)
        for key,value in header_pattern.findall(data):
            rows.append((key, value, 'Declared header', 'Unverified declaration'))
        parser=PageMetadata(); parser.feed(data)
        for generator in parser.generators:
            rows.append(('HTML generator', generator, 'Meta tag', 'Unverified declaration'))
    return result('Website technology evidence', ['Technology / signal','Version / value','Evidence','Confidence'], rows, 'Imports Wappalyzer-style JSON technology lists or saved HTML / HTTP headers. Does not contact the site. Headers and signatures cannot establish hidden backend components or prove vulnerabilities.', 'User-supplied web evidence')


def assets_evidence(path, scope):
    domain = hostname(scope)
    rows = set()
    for line in read_evidence(path).decode('utf-8-sig').splitlines():
        token=line.strip()
        if not token or len(token)>253 or '@' in token:
            continue
        try: name=hostname(token)
        except (ValueError,UnicodeError): continue
        if name == domain or name.endswith('.'+domain):
            rows.add((name, 'Root domain' if name == domain else 'Subdomain', 'Imported / unverified'))
    return result('Asset inventory: '+domain, ['DNS name','Kind','Status'], sorted(rows), 'Imports a one-name-per-line asset list within the entered domain. No enumeration or personal contact harvesting is performed.', 'User-supplied asset list')


def export_report(data, path):
    path=Path(path)
    if path.suffix.lower()=='.csv':
        # Spreadsheet formula injection protection for all imported cells.
        def safe(v):
            v=str(v)
            return "'"+v if v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n')) else v
        with path.open('w',encoding='utf-8',newline='') as f:
            writer=csv.writer(f); writer.writerow(data['columns']); writer.writerows([safe(v) for v in row] for row in data['rows'])
    elif path.suffix.lower()=='.json':
        path.write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')
    else:
        raise ValueError('Use a .csv or .json filename.')


def target_tcp(address, port_text):
    """One explicitly entered IP and one TCP service; no ranges or discovery."""
    ip=ipaddress.ip_address(address.strip())
    if ip.is_multicast or ip.is_unspecified: raise ValueError('Enter one unicast IP address.')
    if not re.fullmatch(r'[0-9]{1,5}',port_text.strip()) or not 1<=int(port_text)<=65535: raise ValueError('Enter one port from 1 to 65535.')
    port=int(port_text); family=socket.AF_INET6 if ip.version==6 else socket.AF_INET
    with socket.socket(family,socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        try:
            code=sock.connect_ex((str(ip),port)); state='Open' if code==0 else 'Closed / refused' if code in (errno.ECONNREFUSED,10061) else 'Indeterminate (socket error '+str(code)+')'
        except OSError as exc: state='Indeterminate: '+str(exc)
    return result('TCP service reachability: '+str(ip),['Address','Port','Protocol','State'],[(ip,port,'TCP',state)],'One connection attempt to the selected service; not a vulnerability scan or a test of other ports. Timeouts and filters are not proof of closure.','Direct TCP connection')


def web_headers(url):
    """One ordinary HEAD request, without authentication, redirects or crawling."""
    import http.client, ssl
    from urllib.parse import urlsplit
    if any(ord(c)<32 or ord(c)==127 for c in url): raise ValueError('Control characters are not allowed.')
    u=urlsplit(url.strip()); host=u.hostname
    if u.scheme not in ('http','https') or not host or u.username or u.password or u.query or u.fragment: raise ValueError('Enter an HTTP(S) URL without credentials, query or fragment.')
    if len(url)>2048: raise ValueError('URL is too long.')
    if u.port not in (None,80,443,8080,8443): raise ValueError('Use a standard HTTP(S) service port.')
    if u.scheme=='https': conn=http.client.HTTPSConnection(host,u.port,timeout=5,context=ssl.create_default_context())
    else: conn=http.client.HTTPConnection(host,u.port,timeout=5)
    try:
        conn.connect(); tls=conn.sock.version() if u.scheme=='https' else 'Not encrypted'
        conn.request('HEAD',u.path or '/',headers={'User-Agent':'BlackVector-Assessment/3.1','Connection':'close'}); r=conn.getresponse()
        headers={k.lower():v for k,v in r.getheaders()}; rows=[('HTTP status',str(r.status)+' '+r.reason,'Observed'),('TLS protocol',tls,'Observed')]
        for k in ('server','x-powered-by','content-type','strict-transport-security','content-security-policy','x-content-type-options','x-frame-options','referrer-policy','permissions-policy'):
            rows.append((k,headers.get(k,'Not returned')[:600],'Header declaration' if k in headers else 'Not observed in this response'))
    finally: conn.close()
    return result('Web response metadata: '+host,['Signal','Value','Evidence'],rows,'Single HEAD response; redirects are not followed. TLS verification is enabled. Missing headers and claimed technologies require context and are not automatically vulnerabilities. No body or cookies collected.','Direct HTTP response')


def sbom_evidence(path):
    obj=json.loads(read_evidence(path))
    if not isinstance(obj,dict) or obj.get('bomFormat')!='CycloneDX' or not isinstance(obj.get('components'),list): raise ValueError('Choose a CycloneDX JSON SBOM containing components.')
    rows=[]
    for item in obj['components']:
        if isinstance(item,dict): rows.append(tuple(str(item.get(k) or 'Not reported')[:500] for k in ('name','version','type','purl')))
    return result('Application component inventory',['Component','Version','Type','Package URL'],rows,'User-supplied SBOM. No vulnerability database matching or verification of installed components; absence of findings is not proof of security.','CycloneDX JSON evidence')


def target_ping(address):
    ip=ipaddress.ip_address(address.strip())
    if ip.is_multicast or ip.is_unspecified: raise ValueError('Enter one unicast IP address.')
    binary=shutil.which('ping')
    if not binary: raise RuntimeError('ping is not installed or not on PATH.')
    args=[binary,'-n','1','-w','1500',str(ip)] if sys.platform=='win32' else [binary,'-c','1',str(ip)]
    proc=subprocess.run(args,capture_output=True,text=True,errors='replace',timeout=4)
    return result('Target connectivity: '+str(ip),['Check','Value'],[('Destination',ip),('Exit code',proc.returncode),('Output',(proc.stdout or proc.stderr).strip()[:4000])],'One ICMP echo request to the entered address. No host discovery. No response does not prove the host is offline.','Direct ping')
