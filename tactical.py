"""Local-only operator workspace helpers. No network probing or command execution."""
from collections import deque
from pathlib import Path
import math

PRESETS = {
    'Black Ops': {'theme':'Black Ops', 'layout':'Left sidebar', 'density':'Comfortable'},
    'Army Tactical': {'theme':'Tactical Olive', 'layout':'Left sidebar', 'density':'Comfortable'},
    'SOC Command': {'theme':'War Room Blue', 'layout':'Left sidebar', 'density':'Compact'},
    'Analyst': {'theme':'Arctic Light', 'layout':'Right sidebar', 'density':'Comfortable'},
    'Minimal Ops': {'theme':'Stealth Black', 'layout':'Top navigation', 'density':'Compact'},
    'Radar Watch': {'theme':'Radar Green', 'layout':'Left sidebar', 'density':'Compact'},
}

PAGES = ('Command Center','Network Assessment','Secure Vault','Terminal Ops','Reports Viewer','Audit Activity','Settings','System Intelligence','Operator Notes','Web Assessment','Application Assessment','Engagement Manager','API Security','Vulnerability Intelligence','Tool Manager')
ALIASES = ('dashboard overview home telemetry','network audit nmap assessment port tcp udp dns geoip ping','encryption decryption files vault','terminal shell console','report evidence export','audit logs activity events','appearance themes customization layout profiles about developer font typography github','system host diagnostics cpu ram disks interfaces sensors battery uptime storage memory','notes mission notebook','web audit website technology wappalyzer dns headers subdomains','application app software sbom component inventory','project findings evidence remediation coverage','openapi swagger contract authentication','cve osv kev advisories package version','external tools installation availability')

def search_pages(query):
    terms=query.casefold().split()
    return [i for i,(name,alias) in enumerate(zip(PAGES,ALIASES)) if all(term in (name+' '+alias).casefold() for term in terms)]

class RateSampler:
    def __init__(self): self.previous=None
    def sample(self, sent, received, now):
        prev=self.previous; self.previous=(sent,received,now)
        if prev is None or now<=prev[2] or sent<prev[0] or received<prev[1]: return None
        dt=now-prev[2]; return ((sent-prev[0])/dt/1024,(received-prev[1])/dt/1024)

def history_append(history,value):
    if isinstance(value,(int,float)) and math.isfinite(value): history.append(max(0,float(value)))

def save_notes(path,text):
    if len(text)>50000: raise ValueError('Notes are limited to 50,000 characters.')
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    import os,tempfile
    fd,temp=tempfile.mkstemp(prefix='.notes-',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf8') as out: out.write(text)
        os.replace(temp,path)
    finally:
        if os.path.exists(temp): os.unlink(temp)
