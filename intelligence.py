"""Offline security evidence analysis. No crawling, exploitation or bulk discovery."""
import json, re, hashlib, shutil
from pathlib import Path
from urllib.parse import urlsplit
from collections import Counter
from assessment import read_evidence, result, hostname

SEVERITIES=('Critical','High','Medium','Low','Informational','Unrated')
CONTROLS=('Information gathering','Configuration and deployment','Identity management','Authentication','Authorization','Session management','Input validation / SQL injection','Input validation / XSS','Error handling','Cryptography','Business logic','Client-side security','API security','Data exposure / privacy','File upload and storage')
TOOLS={'Nmap':'nmap','Subfinder':'subfinder','Assetfinder':'assetfinder','theHarvester':'theHarvester','Dmitry':'dmitry','Amass':'amass','WhatWeb':'whatweb','Nikto':'nikto','OWASP ZAP':'zaproxy','SSLyze':'sslyze','Trivy':'trivy','Semgrep':'semgrep','OSV-Scanner':'osv-scanner','Gitleaks':'gitleaks'}

def load_json(path):
    return json.loads(read_evidence(path))

def cookie_review(path):
    """Read a supplied HTTP header capture; never return cookie values or names."""
    rows=[]
    for line in read_evidence(path).decode('utf-8-sig',errors='replace').splitlines():
        if not line.lower().startswith('set-cookie:'): continue
        pieces=line.split(':',1)[1].split(';')
        if '=' not in pieces[0]: continue
        attrs={}
        for part in pieces[1:]:
            k,_,v=part.strip().partition('='); attrs[k.lower()]=v.strip().lower()
        same=attrs.get('samesite','Not declared'); same=same if same in ('lax','strict','none','Not declared') else 'Unrecognized'
        rows.append((f'Cookie {len(rows)+1}', 'Present' if 'secure' in attrs else 'Not declared','Present' if 'httponly' in attrs else 'Not declared',same,'Explicit' if 'domain' in attrs else 'Host-only default','Declared' if 'path' in attrs else 'Default','Declared' if 'max-age' in attrs or 'expires' in attrs else 'Session default'))
    return result('Cookie attribute review',['Cookie','Secure','HttpOnly','SameSite','Domain','Path','Lifetime'],rows,'Values and names are omitted. Missing attributes require context; this does not test authentication or session behavior.','Supplied HTTP header capture')

def header_review(path):
    headers={}
    wanted=('strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy','access-control-allow-origin','access-control-allow-credentials')
    for line in read_evidence(path).decode('utf-8-sig',errors='replace').splitlines():
        key,sep,val=line.partition(':'); key=key.lower().strip()
        if sep and key in wanted: headers.setdefault(key,[]).append(val.strip())
    rows=[]
    for k in wanted:
        values=headers.get(k,[]); status='Present' if values else 'Not observed'
        if k=='access-control-allow-origin' and '*' in values: status='Wildcard observed; review context'
        if k=='access-control-allow-credentials' and 'true' in [v.lower() for v in values]: status='Credentials allowed; review context'
        rows.append((k,status,len(values)))
    return result('HTTP security policy review',['Header','Observation','Occurrences'],rows,'Presence is not proof of effective policy. Header values, credentials and response bodies are not retained. Review effective policies manually.','Supplied HTTP header capture')

def api_review(path):
    obj=load_json(path)
    if not isinstance(obj,dict) or not ('openapi' in obj or obj.get('swagger')=='2.0') or not isinstance(obj.get('paths'),dict): raise ValueError('Choose an OpenAPI or Swagger JSON document.')
    rows=[]
    for route,methods in obj['paths'].items():
        if not isinstance(methods,dict): continue
        for method,op in methods.items():
            if method.lower() not in ('get','put','post','delete','options','head','patch','trace') or not isinstance(op,dict): continue
            sec=op.get('security',obj.get('security'))
            if sec is None: status='Not declared'
            elif not sec or {} in sec: status='Anonymous permitted by declaration'
            else: status='Security requirement declared'
            # No endpoint execution, examples or tokens retained.
            rows.append((method.upper(),str(route)[:500],status,str(len(op.get('parameters',[]))) if isinstance(op.get('parameters',[]),list) else 'Unknown'))
    return result('API contract security review',['Method','Declared route','Security declaration','Parameters'],rows,'Only supplied contract metadata is analyzed. No API requests, authentication bypass or endpoint discovery. A declaration does not prove runtime enforcement.','OpenAPI / Swagger JSON')

def email_policy(path):
    rows=[]
    for line in read_evidence(path).decode('utf-8-sig',errors='replace').splitlines():
        lower=line.lower()
        if 'v=spf1' in lower:
            rows.append(('SPF','Record present','Review terminal policy' if not re.search(r'(?<!\S)[~-]all(?:\s|"|$)',lower) else 'Terminal softfail/fail observed'))
        elif 'v=dmarc1' in lower:
            p=re.search(r'\bp\s*=\s*(none|quarantine|reject)\b',lower); rows.append(('DMARC','Record present',p.group(1) if p else 'Policy not recognized'))
        elif 'v=dkim1' in lower: rows.append(('DKIM','Record present','Key omitted; verify selector and signing separately'))
    return result('Domain email policy',['Policy','Evidence','Observation'],rows,'Review supplied TXT records only. No mailbox discovery, personal email harvesting, or message sending.','Supplied DNS TXT evidence')

def osv_matches(sbom_path, advisory_path):
    """Exact package ecosystem/name/version match, never guesses from banner text."""
    sbom=load_json(sbom_path); feed=load_json(advisory_path)
    if not isinstance(sbom,dict) or sbom.get('bomFormat')!='CycloneDX' or not isinstance(sbom.get('components'),list): raise ValueError('Choose a CycloneDX JSON SBOM.')
    if isinstance(feed,dict): feed=feed.get('vulns',[feed] if 'id' in feed else None)
    if not isinstance(feed,list): raise ValueError('Choose OSV JSON advisory object, list or vulns export.')
    ecosystems={'pypi':'PyPI','npm':'npm','maven':'Maven','golang':'Go','cargo':'crates.io','nuget':'NuGet','gem':'RubyGems','composer':'Packagist'}
    from urllib.parse import unquote
    packages={}
    for c in sbom['components']:
        if not isinstance(c,dict): continue
        purl=str(c.get('purl','')); m=re.fullmatch(r'pkg:([^/]+)/([^@?#]+)@([^?#]+)(?:\?[^#]*)?(?:#.*)?',purl)
        if not m: continue
        typ,name,version=m.groups(); eco=ecosystems.get(typ); name=unquote(name); version=unquote(version)
        if not eco or version!=str(c.get('version','')): continue
        if eco=='Maven': name=name.replace('/',':',1)
        if eco=='PyPI': name=re.sub(r'[-_.]+','-',name).lower()
        packages.setdefault((eco,name),set()).add(version)
    rows=set()
    for adv in feed:
        if not isinstance(adv,dict) or not adv.get('id') or adv.get('withdrawn'): continue
        for item in adv.get('affected',[]):
            if not isinstance(item,dict) or not isinstance(item.get('package'),dict): continue
            pkg=item['package']; eco=pkg.get('ecosystem'); name=pkg.get('name')
            if not isinstance(eco,str) or not isinstance(name,str): continue
            if eco=='PyPI': name=re.sub(r'[-_.]+','-',name).lower()
            versions=item.get('versions',[])
            if not isinstance(versions,list): continue
            for version in packages.get((eco,name),set()):
                if version in versions: rows.add((eco,name,version,str(adv['id'])[:150],'Potential match / review',str(adv.get('summary','Not supplied'))[:500]))
    return result('Offline advisory correlation',['Ecosystem','Package','Version','Advisory','Status','Summary'],sorted(rows),'Matches explicit OSV affected version lists only, using package URLs. Version ranges, withdrawn advisories and ambiguous identities are not evaluated. No match is not evidence of safety; matches are not proof of exploitation.','Supplied CycloneDX + OSV JSON')

def advisory_catalog(path):
    obj=load_json(path)
    if not isinstance(obj,dict) or not isinstance(obj.get('vulnerabilities'),list): raise ValueError('Choose a CISA KEV JSON catalog.')
    rows=[]
    for v in obj['vulnerabilities']:
        if isinstance(v,dict): rows.append(tuple(str(v.get(k,'Not supplied'))[:600] for k in ('cveID','vendorProject','product','dateAdded','requiredAction')))
    return result('Known Exploited Vulnerabilities catalog',['CVE','Vendor','Product','Date added','Required action'],rows,'Offline catalog; not a match against the assessed system. Verify current advisory and applicability separately.','Supplied CISA KEV JSON')

def state_bucket(value):
    v=str(value).casefold().strip()
    if v in ('open','listening'): return 'Open'
    if v in ('closed','closed / refused'): return 'Closed'
    if v in ('filtered','unfiltered','open|filtered','closed|filtered'): return v.capitalize()
    return 'Other / uncertain'

def port_counts(data):
    if 'State' not in data['columns']: return {}
    c=data['columns'].index('State'); return dict(Counter(state_bucket(r[c]) for r in data['rows']))

def tool_inventory():
    rows=[]
    for name,exe in TOOLS.items():
        found=shutil.which(exe); rows.append((name,'Detected' if found else 'Not detected',found or 'Not on PATH','Evidence-only / no execution'))
    return result('Tool availability',['Tool','Availability','Executable','Integration mode'],rows,'PATH detection is not validation of installation, version or integration. No external tools are launched.','Local executable lookup')

def sha256_file(path): return hashlib.sha256(read_evidence(path)).hexdigest()

def scanner_report(path):
    """Read selected summary fields only from ZAP JSON or SARIF. No payloads, URLs, code or secrets."""
    obj=load_json(path); rows=[]
    if not isinstance(obj,dict): raise ValueError('Choose ZAP JSON or SARIF JSON evidence.')
    if isinstance(obj.get('site'),list):
        for site in obj['site']:
            if not isinstance(site,dict): continue
            for a in site.get('alerts',[]):
                if not isinstance(a,dict): continue
                risk={'0':'Informational','1':'Low','2':'Medium','3':'High'}.get(str(a.get('riskcode')),'Unrated')
                rows.append((str(a.get('pluginid','Unknown'))[:120],str(a.get('name',a.get('alert','Unnamed alert')))[:250],risk,'Unverified',str(len(a.get('instances',[]))) if isinstance(a.get('instances'),list) else 'Unknown'))
        source='ZAP JSON summary'
    elif isinstance(obj.get('runs'),list) and obj.get('version')=='2.1.0':
        for run in obj['runs']:
            if not isinstance(run,dict):continue
            for a in run.get('results',[]):
                if not isinstance(a,dict):continue
                rule=str(a.get('ruleId','Unknown'))[:150]; level=str(a.get('level','Not specified'))[:80]
                rows.append((rule,'Static-analysis rule result','Unrated','Unverified / '+level,'1'))
        source='SARIF 2.1.0 summary'
    else:raise ValueError('Unsupported report structure; use ZAP JSON or SARIF 2.1.0 JSON.')
    return result('Imported scanner findings summary',['Rule','Title','Reported severity','Status','Instances'],rows,'Only summary metadata retained; source-provided severity is not validated. Request URLs, payloads, source snippets and raw evidence are omitted. Review in Findings Manager before confirmation.',source)

def technology_advisories(tech_path,catalog_path):
    """Match explicit, reviewer-curated exact labels and version pairs. No inference or live queries."""
    tech=load_json(tech_path); feed=load_json(catalog_path)
    if isinstance(tech,dict):tech=tech.get('technologies')
    if not isinstance(tech,list) or not isinstance(feed,list):raise ValueError('Expected technology list and curated advisory JSON list.')
    index={}
    for t in tech:
        if isinstance(t,dict) and isinstance(t.get('name'),str) and isinstance(t.get('version'),str) and t['version'].strip():index[(t['name'].casefold().strip(),t['version'].strip())]=t['name']
    rows=set()
    for a in feed:
        if not isinstance(a,dict) or not all(isinstance(a.get(k),str) for k in ('technology','version','cve','reference')):continue
        key=(a['technology'].casefold().strip(),a['version'].strip()); cve=a['cve'].upper()
        if key in index and re.fullmatch(r'CVE-\d{4}-\d{4,}',cve):
            rows.add((index[key][:250],key[1][:100],cve,'Potential match / review',a['reference'][:500]))
    return result('Technology advisory cross-reference',['Technology','Version','CVE','Status','Reference'],sorted(rows),'Exact label and version match against an operator-curated catalog. No range inference or automatic CVE discovery; validate identity and vendor advisory before assigning severity.','Supplied technology and curated advisory JSON')
