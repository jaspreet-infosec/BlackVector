"""One explicit HTTP HEAD request, with local analysis of the returned metadata.
No crawler, redirects, subdomain discovery, port sweeps or vulnerability probes.
"""
import http.client
import ipaddress
import re
import ssl
from urllib.parse import urlsplit
from assessment import result, hostname

CATEGORIES = ('Overview','Subdomains','Port Analysis','Technology Stack','IP & DNS',
              'Email Security','HTTP & TLS','Cookie Security','API Security','Findings')
POLICIES = ('strict-transport-security','content-security-policy','x-content-type-options',
            'x-frame-options','referrer-policy','permissions-policy',
            'access-control-allow-origin','access-control-allow-credentials')


def parse_url(text):
    text = text.strip()
    if not text or len(text)>2048 or any(ord(c)<33 or ord(c)==127 for c in text):
        raise ValueError('Enter one website URL without spaces or control characters.')
    if '://' not in text: text = 'https://' + text
    u = urlsplit(text)
    if u.scheme not in ('http','https') or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment or '?' in text or '#' in text:
        raise ValueError('Use HTTP(S) without credentials, query strings or fragments.')
    if '\\' in text: raise ValueError('Backslashes are not allowed in URLs.')
    try: host = str(ipaddress.ip_address(u.hostname))
    except ValueError: host = hostname(u.hostname)
    port = u.port if u.port is not None else (443 if u.scheme=='https' else 80)
    if port not in (80,443,8080,8443): raise ValueError('Use a standard web service port (80, 443, 8080, 8443).')
    path = u.path or '/'
    if not path.startswith('/') or path.startswith('//') or not path.isascii():
        raise ValueError('Enter a standard ASCII URL path (percent-encode non-ASCII characters).')
    return u.scheme,host,port,path


def safe_claim(value):
    # Preserve simple product/version declarations only; discard arbitrary header text.
    value = value.strip()
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,119}',value): return value
    return 'Declared (value omitted)'


def analyze_response(scheme, host, port, status, tls, headers):
    """Pure function; raw cookies, bodies, credentials and header values never retained."""
    grouped={}
    for name,value in headers: grouped.setdefault(name.lower(),[]).append(value)
    def make(title, columns, rows, note):
        return result(title+' — '+host,columns,rows,note,'Single HTTP HEAD response / local interpretation')
    pages={}
    pages['Overview']=make('Website overview',['Property','Observation'],[
        ('Host',host),('Scheme',scheme.upper()),('HTTP status',status),('Web service port',port),('TLS',tls),
        ('Scope','One response; no redirect following'),('Vulnerability testing','Not performed')],
        'A reachable website is not necessarily secure. Select a category to inspect the same response without issuing another request.')
    pages['Subdomains']=make('Domain scope',['Host','Status'],[(host,'Entered host only')],
        'Subdomain discovery was not performed. This is not an asset inventory; unknown subdomains are not counted.')
    pages['Port Analysis']=make('Web service reachability',['Host','Port','Protocol','State'],[(host,port,'TCP','Open')],
        'Only the URL service accepted a connection and returned HTTP. Other ports, UDP, closed and filtered states were not assessed.')
    tech=[]
    for key,label in [('server','Server declaration'),('x-powered-by','Framework / runtime declaration')]:
        for v in grouped.get(key,[]): tech.append((label,safe_claim(v),'Unverified header claim'))
    if not tech: tech.append(('Software identity','Unknown','No usable declaration'))
    pages['Technology Stack']=make('Technology indicators',['Category','Observed declaration','Confidence'],tech,
        'Header claims may be absent, inaccurate or describe a proxy. Backend components and CVE applicability are not established.')
    pages['IP & DNS']=make('URL identity',['Property','Observation'],[('Entered host',host),('DNS inventory','Not checked'),('GeoIP','Not checked')],
        'The website check does not enumerate addresses or DNS records. Use the separate Network Assessment workspace for an explicit DNS lookup.')
    pages['Email Security']=make('Email security',['Policy','Status'],[(x,'Not checked') for x in ('SPF','DKIM','DMARC','MX')],
        'Select Check SPF / DMARC to review policies for this exact domain. No mailboxes or personal addresses are collected.')
    policy=[]
    for key in POLICIES:
        vals=grouped.get(key,[]); observation='Present' if vals else 'Not observed'
        if key=='access-control-allow-origin' and any(v.strip()=='*' for v in vals): observation='Wildcard declared; review context'
        if key=='access-control-allow-credentials' and any(v.strip().lower()=='true' for v in vals): observation='Credentials allowed; review context'
        policy.append((key,observation,len(vals)))
    pages['HTTP & TLS']=make('HTTP and TLS',['Signal','Observation','Occurrences'],[('HTTP status',status,1),('TLS protocol',tls,1)]+policy,
        'HTTPS uses certificate and hostname verification. Header presence does not establish effective protection. No TLS cipher sweep or redirects.')
    cookies=[]
    for line in grouped.get('set-cookie',[]):
        parts=line.split(';')
        if '=' not in parts[0]: continue
        attrs={p.strip().partition('=')[0].lower():p.strip().partition('=')[2].lower() for p in parts[1:]}
        same=attrs.get('samesite','Not declared'); same=same if same in ('lax','strict','none','Not declared') else 'Unrecognized'
        cookies.append((f'Cookie {len(cookies)+1}', 'Present' if 'secure' in attrs else 'Not declared','Present' if 'httponly' in attrs else 'Not declared',same,'Explicit' if 'domain' in attrs else 'Host-only default','Declared' if 'expires' in attrs or 'max-age' in attrs else 'Session default'))
    pages['Cookie Security']=make('Cookie security',['Cookie','Secure','HttpOnly','SameSite','Domain','Lifetime'],cookies,
        'Only Set-Cookie attributes on this HEAD response; names and values are discarded. No cookies observed does not mean the site uses none.')
    content=grouped.get('content-type',[])
    media=content[0].split(';',1)[0].strip().lower() if content else ''
    media=media if re.fullmatch(r'[a-z0-9.+-]+/[a-z0-9.+-]+',media) else 'Not observed / omitted'
    pages['API Security']=make('API response observations',['Signal','Observation'],[('Content type',media),('CORS policy','See HTTP & TLS'),('API routes','Not discovered'),('Authentication and authorization','Not tested')],
        'No API discovery, authenticated requests or endpoint execution. Use the separate API workspace for contract review.')
    findings=[]
    if scheme=='http': findings.append(('Transport','Review','HTTP response was not encrypted','Use HTTPS for sensitive traffic.'))
    for key,obs,_ in policy:
        if obs!='Present' and (key in POLICIES[:6] or obs!='Not observed'):
            if key=='strict-transport-security' and scheme!='https': continue
            findings.append((key,'Review',obs,'Review the intended response policy and deployment context.'))
    for cookie,secure,httponly,same,_,_ in cookies:
        if secure!='Present' or httponly!='Present' or same in ('Not declared','Unrecognized'):
            findings.append((cookie,'Review','One or more attributes require review','Check cookie purpose and intended security attributes.'))
    pages['Findings']=make('Configuration review',['Control','Status','Observation','Recommendation'],findings,
        'These are review candidates, not confirmed vulnerabilities. SQL injection, XSS, access control, CVE applicability and data exposure were not tested. Zero observations does not mean secure.')
    return pages


def check_website(text):
    scheme,host,port,path=parse_url(text)
    conn=(http.client.HTTPSConnection(host,port,timeout=5,context=ssl.create_default_context()) if scheme=='https' else http.client.HTTPConnection(host,port,timeout=5))
    try:
        conn.connect()
        tls=conn.sock.version() if scheme=='https' else 'Not encrypted'
        conn.request('HEAD',path,headers={'User-Agent':'BlackVector-WebCheck/3.1','Connection':'close'})
        response=conn.getresponse()
        return analyze_response(scheme,host,port,response.status,tls,response.getheaders())
    finally: conn.close()


def combined(pages):
    rows=[]
    for key in CATEGORIES:
        page=pages[key]
        for row in page['rows']:
            rows.append((key,' / '.join(page['columns']), ' | '.join(row)))
        rows.append((key,'Limitations',page['note']))
    return result('Website configuration review',['Category','Fields','Observation'],rows,
                  'One response only. Untested categories remain untested. No exploitability or security certification.', 'Direct website check / local interpretation')


def check_mail_policy(text):
    """Review SPF/DMARC for the exact explicitly entered domain, no mailbox discovery."""
    _,host,_,_=parse_url(text)
    host=hostname(host)
    import dns.resolver
    import dns.exception
    resolver=dns.resolver.Resolver(); resolver.timeout=1.5; resolver.lifetime=2.5
    rows=[]
    for policy,name,marker in [('SPF',host,'v=spf1'),('DMARC','_dmarc.'+host,'v=dmarc1')]:
        try:
            answer=resolver.resolve(name+'.','TXT',search=False)
            values=[''.join(part.decode('utf-8',errors='replace') for part in record.strings) for record in answer]
            matches=[v for v in values if v.strip().lower().startswith(marker)]
            if len(matches)!=1: rows.append((policy,'Review','No matching record' if not matches else 'Multiple matching records')); continue
            value=matches[0].lower()
            if policy=='SPF':
                terminal=re.search(r'(?<!\S)([+?~-]?)all(?:\s|$)',value)
                obs={'-':'Fail','~':'Softfail','?':'Neutral','+':'Pass','':'Pass'}.get(terminal.group(1),'Unknown') if terminal else 'No all mechanism observed'
            else:
                match=re.search(r'(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)',value); obs=match.group(1) if match else 'Policy not recognized'
            rows.append((policy,'Record observed',obs))
        except (dns.resolver.NXDOMAIN,dns.resolver.NoAnswer): rows.append((policy,'Not observed','No DNS answer'))
        except dns.exception.DNSException: rows.append((policy,'Unavailable','Resolver error or timeout'))
    rows.append(('DKIM','Not checked','Requires a known selector; not guessed'))
    rows.append(('MX','Not checked','Use Network Assessment DNS for a specific domain'))
    return result('Domain email policy — '+host,['Policy','Status','Observation'],rows,'Exact entered domain only; SPF and DMARC declarations do not prove effective mail authentication. No raw TXT values, addresses, keys or mailbox discovery.','Configured DNS resolver / explicit mail policy check')
