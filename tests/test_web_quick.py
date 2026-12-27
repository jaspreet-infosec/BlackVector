import unittest, threading, tempfile, json
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from unittest.mock import patch
import http.client
from web_quick import parse_url, analyze_response, check_website, combined, CATEGORIES
from assessment import export_report

class QuickWebTests(unittest.TestCase):
    def sample(self):
        return analyze_response('https','example.com',443,200,'TLSv1.3',[
            ('Server','ExampleServer/1.0'),('X-Powered-By','PHP/8.2'),('Set-Cookie','private_name=private_value; Secure; HttpOnly; SameSite=Lax'),
            ('Set-Cookie','other_name=other_value; SameSite=none'),('Content-Type','application/json; charset=utf-8'),
            ('X-Content-Type-Options','nosniff'),('Access-Control-Allow-Origin','*'),('Authorization','private_token')])
    def test_categories_and_shape(self):
        pages=self.sample(); self.assertEqual(tuple(pages),CATEGORIES)
        for page in pages.values():
            self.assertTrue(all(len(r)==len(page['columns']) for r in page['rows']))
    def test_url_validation(self):
        self.assertEqual(parse_url('example.com'),('https','example.com',443,'/'))
        self.assertEqual(parse_url('http://127.0.0.1:8080/test')[2],8080)
        for v in ('file:///etc/passwd','https://a:b@example.com','https://example.com/?key=private','https://example.com/#','http://example.com:25','https://example.com/\nabc','https://example.com\\x','https://*.example.com','https://example.com//x'):
            with self.subTest(v=v),self.assertRaises(ValueError):parse_url(v)
    def test_cookie_and_sensitive_redaction(self):
        pages=self.sample(); serialized=json.dumps(pages)
        for secret in ('private_name','private_value','other_name','other_value','private_token'):self.assertNotIn(secret,serialized)
        self.assertEqual(pages['Cookie Security']['rows'][0][1:4],['Present','Present','lax'])
        self.assertEqual(len(pages['Cookie Security']['rows']),2)
    def test_uncertainty_and_no_false_scan(self):
        pages=self.sample(); self.assertEqual(pages['Port Analysis']['rows'],[['example.com','443','TCP','Open']]); self.assertIn('not assessed',pages['Port Analysis']['note']);self.assertIn('not performed',pages['Subdomains']['note']); self.assertTrue(all(r[1]=='Not checked' for r in pages['Email Security']['rows']))
    def test_technology_and_findings(self):
        pages=self.sample(); self.assertIn(['Server declaration','ExampleServer/1.0','Unverified header claim'],pages['Technology Stack']['rows']); self.assertTrue(all(r[1]=='Review' for r in pages['Findings']['rows']));self.assertIn('not confirmed vulnerabilities',pages['Findings']['note']);self.assertIn('application/json',str(pages['API Security']['rows']))
    def test_empty_headers(self):
        p=analyze_response('http','example.com',80,405,'Not encrypted',[]);self.assertEqual(p['Cookie Security']['rows'],[]);self.assertIn('Unknown',str(p['Technology Stack']['rows']));self.assertIn('Transport',str(p['Findings']['rows']))
    def test_single_http_request_no_redirect(self):
        requests=[]
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                requests.append((self.command,self.path));self.send_response(302);self.send_header('Location','/other');self.send_header('Set-Cookie','token=secret; Secure');self.end_headers()
            def do_GET(self):requests.append((self.command,self.path));self.send_error(500)
            def log_message(self,*args):pass
        orig=http.client.HTTPConnection
        with HTTPServer(('127.0.0.1',0),Handler) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                with patch('web_quick.http.client.HTTPConnection',side_effect=lambda host,port,timeout:orig('127.0.0.1',server.server_port,timeout=timeout)):
                    pages=check_website('http://127.0.0.1/fixture')
                self.assertEqual(requests,[('HEAD','/fixture')]);self.assertEqual(dict(pages['Overview']['rows'])['HTTP status'],'302');self.assertNotIn('token=secret',str(pages))
            finally:server.shutdown();t.join()
    def test_combined_report(self):
        from assessment_pdf import write_pdf
        pages=self.sample(); data=combined(pages);self.assertEqual(set(r[0] for r in data['rows']),set(CATEGORIES))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'quick.pdf';write_pdf(data,path);self.assertTrue(path.read_bytes().startswith(b'%PDF'))
            json_path=Path(tmp)/'quick.json';export_report(data,json_path);self.assertNotIn('private_value',json_path.read_text())
    def test_mail_policy_exact_domain_redacted(self):
        from types import SimpleNamespace
        from web_quick import check_mail_policy
        with patch('dns.resolver.Resolver') as factory:
            resolve=factory.return_value.resolve
            resolve.side_effect=[[SimpleNamespace(strings=[b'v=spf1 -all'])],[SimpleNamespace(strings=[b'v=DMARC1; p=reject; rua=mailto:private@example.com'])]]
            data=check_mail_policy('https://example.com')
            self.assertEqual([x.args[:2] for x in resolve.call_args_list],[('example.com.','TXT'),('_dmarc.example.com.','TXT')]); self.assertNotIn('private@example.com',str(data)); self.assertIn(['DMARC','Record observed','reject'],data['rows'])
    def test_mail_policy_timeout_not_absence(self):
        import dns.exception
        from web_quick import check_mail_policy
        with patch('dns.resolver.Resolver') as factory:
            factory.return_value.resolve.side_effect=dns.exception.Timeout
            data=check_mail_policy('https://example.com')
            self.assertEqual(data['rows'][0][1],'Unavailable')
