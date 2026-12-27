"""Local engagement storage. Evidence is explicit, never auto-scored."""
import sqlite3,json,datetime,hashlib,os
from contextlib import contextmanager
from pathlib import Path
from intelligence import SEVERITIES,CONTROLS
from assessment import result

STATES=('Unverified','Confirmed','False positive','Remediated','Retested')
CONTROL_STATES=('Not tested','Pass','Fail','Not applicable','Needs review')
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
def text(v,limit=4000):
    v=str(v).strip()
    if len(v)>limit: raise ValueError('Text exceeds allowed length.')
    return v

class Store:
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        if not self.path.exists():
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        with self.connect() as db: db.executescript('''
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY,name TEXT NOT NULL,scope TEXT NOT NULL,created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY,project INTEGER NOT NULL REFERENCES projects(id),title TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL,asset TEXT NOT NULL,evidence TEXT NOT NULL,remediation TEXT NOT NULL,updated TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,project INTEGER NOT NULL REFERENCES projects(id),title TEXT NOT NULL,sha TEXT NOT NULL,payload TEXT NOT NULL,created TEXT NOT NULL,UNIQUE(project,sha));
        CREATE TABLE IF NOT EXISTS controls(project INTEGER NOT NULL REFERENCES projects(id),name TEXT NOT NULL,status TEXT NOT NULL,notes TEXT NOT NULL,PRIMARY KEY(project,name));''')
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path);db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON')
        try:
            with db: yield db
        finally: db.close()
    def query(self,sql,args=()):
        with self.connect() as db:return [dict(r) for r in db.execute(sql,args)]
    def create_project(self,name,scope):
        name=text(name,180);scope=text(scope,8000)
        if not name or not scope:raise ValueError('Project name and authorized scope are required.')
        with self.connect() as db:return db.execute('INSERT INTO projects(name,scope,created) VALUES(?,?,?)',(name,scope,now())).lastrowid
    def projects(self):return self.query('SELECT * FROM projects ORDER BY id DESC')
    def findings(self,p):return self.query('SELECT * FROM findings WHERE project=? ORDER BY id DESC',(p,))
    def evidence(self,p):return self.query('SELECT id,title,sha,created FROM evidence WHERE project=? ORDER BY id DESC',(p,))
    def controls(self,p):
        saved={r['name']:r for r in self.query('SELECT * FROM controls WHERE project=?',(p,))}
        return [saved.get(n,{'name':n,'status':'Not tested','notes':''}) for n in CONTROLS]
    def finding(self,p,title,severity,status,asset,evidence,remediation,id=None):
        title=text(title,250); asset=text(asset,500); evidence=text(evidence,8000); remediation=text(remediation,8000)
        if not title or severity not in SEVERITIES or status not in STATES:raise ValueError('Title, valid severity and status required.')
        if status=='Confirmed' and not evidence:raise ValueError('Confirmed findings require reviewer evidence.')
        vals=(title,severity,status,asset,evidence,remediation,now())
        with self.connect() as db:
            if id is None:return db.execute('INSERT INTO findings(title,severity,status,asset,evidence,remediation,updated,project) VALUES(?,?,?,?,?,?,?,?)',(*vals,p)).lastrowid
            if db.execute('UPDATE findings SET title=?,severity=?,status=?,asset=?,evidence=?,remediation=?,updated=? WHERE id=? AND project=?',(*vals,id,p)).rowcount!=1:raise ValueError('Finding not found in selected project.')
            return id
    def set_control(self,p,name,status,notes):
        if name not in CONTROLS or status not in CONTROL_STATES:raise ValueError('Unknown control or status.')
        with self.connect() as db:db.execute('INSERT INTO controls VALUES(?,?,?,?) ON CONFLICT(project,name) DO UPDATE SET status=excluded.status,notes=excluded.notes',(p,name,status,text(notes,4000)))
    def attach(self,p,data):
        if not isinstance(data,dict) or not isinstance(data.get('columns'),list) or not data['columns'] or len(data['columns'])>12 or not isinstance(data.get('rows'),list) or len(data['rows'])>10000:raise ValueError('Invalid structured evidence.')
        if not all(isinstance(c,str) for c in data['columns']) or not all(isinstance(row,list) and len(row)==len(data['columns']) and all(isinstance(v,str) for v in row) for row in data['rows']):raise ValueError('Invalid evidence row width.')
        payload=json.dumps(data,sort_keys=True,ensure_ascii=False,allow_nan=False)
        if len(payload.encode())>2*1024*1024:raise ValueError('Evidence exceeds 2 MiB.')
        sha=hashlib.sha256(payload.encode()).hexdigest()
        with self.connect() as db:db.execute('INSERT OR IGNORE INTO evidence(project,title,sha,payload,created) VALUES(?,?,?,?,?)',(p,text(data.get('title','Evidence'),500),sha,payload,now()))
        return sha
    def get_evidence(self,p,id):
        rows=self.query('SELECT payload,sha FROM evidence WHERE id=? AND project=?',(id,p))
        if not rows:raise ValueError('Evidence not found.')
        row=rows[0]
        if hashlib.sha256(row['payload'].encode()).hexdigest()!=row['sha']:raise ValueError('Evidence integrity check failed.')
        return json.loads(row['payload'])
    def consolidated(self,p):
        from collections import Counter
        project=self.query('SELECT * FROM projects WHERE id=?',(p,))[0]; findings=self.findings(p); ev=self.evidence(p); controls=self.controls(p)
        rows=[]
        for f in findings:rows.append(('Finding',f['title'],f['severity'],f['status'],f['asset'],f['evidence']+'\nRemediation: '+f['remediation']))
        for c in controls:rows.append(('Control',c['name'],'—',c['status'],'—',c['notes']))
        for e in ev:rows.append(('Evidence',e['title'],'—','Imported / recorded','—','SHA-256: '+e['sha']+'\n'+e['created']))
        if len(rows)>10000:raise ValueError('Project exceeds report limit.')
        data=result('Engagement register: '+project['name'],['Category','Title','Severity','Status','Asset','Evidence / notes'],rows,'Authorized scope recorded by operator: '+project['scope']+'\nFindings are operator-entered; evidence register includes hashes, not complete attached evidence contents.','Local engagement database')
        data['severity_counts']=dict(Counter(f['severity'] for f in findings if f['status']=='Confirmed'))
        return data
