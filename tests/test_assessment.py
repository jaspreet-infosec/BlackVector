import csv
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import assessment as a

class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory(); self.root=Path(self.directory.name)
    def tearDown(self): self.directory.cleanup()
    def file(self,name,content):
        p=self.root/name; p.write_text(content,encoding='utf8'); return p
    def test_local_tcp_open(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0)); listener.listen(1)
            self.assertEqual(a.local_tcp(str(listener.getsockname()[1]))['rows'][0][3],'Open')
    def test_local_tcp_refused(self):
        with socket.socket() as bound:
            bound.bind(('127.0.0.1',0))
            self.assertIn('refused',a.local_tcp(str(bound.getsockname()[1]))['rows'][0][3])
    def test_invalid_tcp(self):
        for invalid in ['0','65536','1-10','example.com','1;echo']:
            with self.assertRaises(ValueError): a.local_tcp(invalid)
    def test_ping_fixed_loopback(self):
        from types import SimpleNamespace
        with patch('assessment.shutil.which',return_value='/usr/bin/ping'), patch('assessment.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout='reply',stderr='')) as run:
            self.assertEqual(a.loopback_ping()['rows'][0][1],'127.0.0.1'); self.assertEqual(run.call_args.args[0][-1],'127.0.0.1'); self.assertEqual(run.call_args.kwargs['timeout'],4)
    def test_port_inventory_udp(self):
        from types import SimpleNamespace
        c=SimpleNamespace(laddr=('127.0.0.1',9999),type=socket.SOCK_DGRAM,status='NONE',pid=None)
        with patch('assessment.psutil.net_connections',return_value=[c]):
            rows=a.local_ports('UDP')['rows']; self.assertEqual(rows[0][2],'UDP'); self.assertIn('not reachability-tested',rows[0][3])
    def test_network_info(self): self.assertEqual(a.network_info()['columns'][0],'Interface')
    def test_domain_validation(self):
        self.assertEqual(a.hostname('EXAMPLE.COM.'),'example.com')
        for invalid in ['https://example.com','*.example.com','192.0.2.1','a..com','-x.com','foo.com; hi']:
            with self.assertRaises(ValueError): a.hostname(invalid)
    def test_dns_mock(self):
        from types import SimpleNamespace
        import dns.resolver
        class Answer(list): rrset=SimpleNamespace(ttl=60)
        with patch('dns.resolver.Resolver') as factory:
            resolver=factory.return_value; resolver.resolve.return_value=Answer([SimpleNamespace(to_text=lambda:'192.0.2.1')]); data=a.dns_records('example.com','A'); self.assertEqual(data['rows'],[['A','60','192.0.2.1']]); resolver.resolve.assert_called_once_with('example.com.','A',search=False)
    def test_ip_geo_longest_prefix(self):
        p=self.file('geo.csv','network,country,city\n192.0.0.0/16,Test,Region\n192.0.2.0/24,Test,Specific\n')
        data=dict(a.ip_details('192.0.2.1',p)['rows']); self.assertEqual(data['GeoIP city'],'Specific'); self.assertEqual(dict(a.ip_details('::1')['rows'])['Loopback'],'True')
    def test_nmap_states(self):
        p=self.file('ports.xml','<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><scaninfo type="udp"/><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="udp" portid="53"><state state="open|filtered" reason="no-response"/></port><port protocol="tcp" portid="80"><state state="closed"/></port><extraports state="filtered" count="100"/></ports></host></nmaprun>')
        data=a.nmap_evidence(p); self.assertEqual([r[3] for r in data['rows']],['open|filtered','closed','filtered']); self.assertEqual(data['rows'][2][2],'100 aggregated')
    def test_nmap_reject_entity(self):
        p=self.file('bad.xml','<!DOCTYPE nmaprun [<!ENTITY x "abc">]><nmaprun>&x;</nmaprun>')
        with self.assertRaises(ValueError): a.nmap_evidence(p)
    def test_web_headers_and_meta(self):
        p=self.file('web.html','Server: ExampleServer\r\nSet-Cookie: secret=hidden\r\n<html><meta name="generator" content="Example CMS"></html>')
        data=a.web_evidence(p); self.assertEqual(len(data['rows']),2); self.assertNotIn('secret',str(data))
    def test_wappalyzer_import(self):
        p=self.file('web.json',json.dumps({'technologies':[{'name':'TestCMS','version':'1.0','confidence':80}]})); self.assertEqual(a.web_evidence(p)['rows'][0],['TestCMS','1.0','Imported technology detection','80'])
    def test_assets_scope(self):
        p=self.file('assets.txt','example.com\nwww.example.com\nwww.example.com\nnotexample.com\nexample.com.other.net\nuser@example.com\n')
        self.assertEqual([r[0] for r in a.assets_evidence(p,'example.com')['rows']],['example.com','www.example.com'])
    def test_csv_formula_protection(self):
        p=self.root/'report.csv'; a.export_report(a.result('test',['value'],[['=1+1'],['normal']],'note','test'),p)
        with p.open() as f: rows=list(csv.reader(f))
        self.assertEqual(rows[1][0],"'=1+1"); self.assertEqual(rows[2][0],'normal')
    def test_size_limit(self):
        p=self.root/'big'; p.write_bytes(b'x'*(a.MAX_FILE+1))
        with self.assertRaises(ValueError): a.read_evidence(p)
