import json, tempfile, unittest
from pathlib import Path
from intelligence import (cookie_review,header_review,api_review,email_policy,osv_matches,advisory_catalog,scanner_report,technology_advisories,port_counts,tool_inventory,sha256_file)
from engagement import Store
from assessment import result
from assessment_pdf import write_pdf
from tactical import PAGES,search_pages
from branding import CREDIT,VERSION

class Suite30(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def file(self,name,content):
        p=self.root/name;p.write_text(content if isinstance(content,str) else json.dumps(content),encoding='utf8');return p
    def test_cookie_redaction(self):
        d=cookie_review(self.file('headers.txt','Set-Cookie: privatecookie=secret-token; Secure; HttpOnly; SameSite=Lax\nSet-Cookie: token=private; SameSite=weird\n'))
        self.assertEqual(d['rows'][0][1:4],['Present','Present','lax']);self.assertEqual(d['rows'][1][3],'Unrecognized');self.assertNotIn('secret-token',str(d));self.assertNotIn('privatecookie',str(d))
    def test_headers(self):
        d=header_review(self.file('headers.txt','Access-Control-Allow-Origin: *\nSet-Cookie: token=secret\nContent-Security-Policy: nonce-secret\n'));self.assertIn(['access-control-allow-origin','Wildcard observed; review context','1'],d['rows']);self.assertNotIn('nonce-secret',str(d));self.assertNotIn('token=secret',str(d))
    def test_api(self):
        d=api_review(self.file('api.json',{'openapi':'3.0.0','security':[{'auth':[]}],'paths':{'/demo':{'get':{},'post':{'security':[]},'parameters':[]}}}));self.assertEqual(len(d['rows']),2);self.assertIn('Anonymous permitted by declaration',str(d));self.assertIn('Security requirement declared',str(d))
    def test_api_reject(self):
        with self.assertRaises(ValueError):api_review(self.file('x.json',{}))
    def test_email(self):
        d=email_policy(self.file('txt','v=spf1 -all\nv=DMARC1; p=reject; rua=mailto:private@example.com\nv=DKIM1; p=SECRET'));self.assertEqual(len(d['rows']),3);self.assertNotIn('private@example.com',str(d));self.assertNotIn('SECRET',str(d))
    def test_osv(self):
        sbom=self.file('bom.json',{'bomFormat':'CycloneDX','components':[{'name':'Example_Package','version':'1.0','purl':'pkg:pypi/example_package@1.0'},{'name':'unverified','version':'1.0'}]})
        a={'id':'DEMO-1','affected':[{'package':{'ecosystem':'PyPI','name':'Example-Package'},'versions':['1.0']}]};b=dict(a,id='DEMO-2',withdrawn='2026-01-01');c={'id':'DEMO-3','affected':[{'package':{'ecosystem':'npm','name':'example-package'},'versions':['1.0']}]};d=osv_matches(sbom,self.file('osv.json',[a,b,c]));self.assertEqual(len(d['rows']),1);self.assertIn('DEMO-1',str(d));self.assertNotIn('DEMO-2',str(d));self.assertNotIn('DEMO-3',str(d))
    def test_osv_ranges_not_inferred(self):
        sbom=self.file('b.json',{'bomFormat':'CycloneDX','components':[{'version':'1.0','purl':'pkg:npm/demo@1.0'}]});d=osv_matches(sbom,self.file('o.json',[{'id':'DEMO','affected':[{'package':{'ecosystem':'npm','name':'demo'},'ranges':[{'type':'SEMVER','events':[{'introduced':'0'}]}]}]}]));self.assertEqual(d['rows'],[])
    def test_kev(self):
        d=advisory_catalog(self.file('kev.json',{'vulnerabilities':[{'cveID':'CVE-2099-1234','vendorProject':'Synthetic'}]}));self.assertIn('not a match',d['note']);self.assertEqual(d['rows'][0][0],'CVE-2099-1234')
    def test_technology(self):
        t=self.file('tech.json',{'technologies':[{'name':'Demo','version':'1.0'}]});c=self.file('catalog.json',[{'technology':'demo','version':'1.0','cve':'CVE-2099-1234','reference':'Synthetic only'},{'technology':'Demo','version':'2.0','cve':'CVE-2099-9999','reference':'No match'}]);d=technology_advisories(t,c);self.assertEqual(len(d['rows']),1);self.assertEqual(d['rows'][0][2],'CVE-2099-1234')
    def test_zap(self):
        d=scanner_report(self.file('zap.json',{'site':[{'alerts':[{'pluginid':'1','name':'Demo','riskcode':'3','instances':[{'uri':'secret-url','attack':'secret-payload'}]}]}]}));self.assertEqual(d['rows'][0][2:4],['High','Unverified']);self.assertNotIn('secret-url',str(d));self.assertNotIn('secret-payload',str(d))
    def test_sarif(self):
        d=scanner_report(self.file('x.sarif',{'version':'2.1.0','runs':[{'results':[{'ruleId':'DEMO','level':'error','message':{'text':'secret-source'}}]}]}));self.assertEqual(d['rows'][0][2],'Unrated');self.assertNotIn('secret-source',str(d))
    def test_port_states(self):
        d=result('Ports',['State'],[[s] for s in ['open','closed','filtered','unfiltered','open|filtered','closed|filtered','unknown']],'Demo','Demo');self.assertEqual(len(port_counts(d)),7);self.assertEqual(port_counts(d)['Open|filtered'],1)
    def test_projects_isolation(self):
        store=Store(self.root/'db.sqlite');a=store.create_project('A','Local scope');b=store.create_project('B','Other scope');i=store.finding(a,'Demo','High','Unverified','demo','evidence','fix');self.assertEqual(store.findings(b),[])
        with self.assertRaises(ValueError):store.finding(b,'Demo','High','Unverified','demo','evidence','fix',id=i)
        store.finding(a,'Demo','High','Confirmed','demo','reviewed','fix',id=i);self.assertEqual(store.consolidated(a)['severity_counts'],{'High':1});self.assertEqual(store.consolidated(b)['severity_counts'],{})
    def test_confirmation_requires_evidence(self):
        s=Store(self.root/'db');p=s.create_project('Demo','Scope')
        with self.assertRaises(ValueError):s.finding(p,'Demo','High','Confirmed','','','')
    def test_evidence_integrity(self):
        s=Store(self.root/'db');p=s.create_project('Demo','Scope');d=result('Demo',['A'],[['B']],'Note','Source');h=s.attach(p,d);s.attach(p,d);ev=s.evidence(p);self.assertEqual(len(ev),1);self.assertEqual(ev[0]['sha'],h);self.assertEqual(s.get_evidence(p,ev[0]['id']),d)
        with s.connect() as db:db.execute("UPDATE evidence SET payload='{}'")
        with self.assertRaises(ValueError):s.get_evidence(p,ev[0]['id'])
    def test_invalid_evidence(self):
        s=Store(self.root/'db');p=s.create_project('Demo','Scope')
        with self.assertRaises(ValueError):s.attach(p,{'columns':['A'],'rows':[['B','C']]})
    def test_coverage(self):
        s=Store(self.root/'db');p=s.create_project('Demo','Scope');self.assertTrue(all(c['status']=='Not tested' for c in s.controls(p)));name=s.controls(p)[0]['name'];s.set_control(p,name,'Pass','Reviewed');self.assertEqual(s.controls(p)[0]['status'],'Pass')
    def test_consolidated_report(self):
        s=Store(self.root/'db');p=s.create_project('Demo','Synthetic scope');s.finding(p,'Demo finding','Medium','Confirmed','demo','reviewed','fix');s.attach(p,result('Evidence',['A'],[['B']],'Note','Source'));out=self.root/'report.pdf';write_pdf(s.consolidated(p),out);self.assertTrue(out.read_bytes().startswith(b'%PDF'))
    def test_branding_and_nav(self):
        self.assertEqual(CREDIT,'Developed by JASPREET');self.assertEqual(VERSION,'3.1');self.assertEqual(len(PAGES),15);self.assertEqual(search_pages('openapi'),[12])
    def test_inventory_and_hash(self):
        self.assertGreater(len(tool_inventory()['rows']),10);self.assertEqual(len(sha256_file(self.file('x','text'))),64)
