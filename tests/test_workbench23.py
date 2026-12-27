import os,sys,tempfile,time,socket,threading,unittest,json
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
import assessment as a
from terminal_session import TerminalSession,shells
from assessment_pdf import write_pdf

class Workbench23(unittest.TestCase):
    def test_target_open(self):
        with socket.socket() as s:
            s.bind(('127.0.01'.replace('0.0','0.0.'),0)) if False else s.bind(('127.0.0.1',0)); s.listen()
            self.assertEqual(a.target_tcp('127.0.0.1',str(s.getsockname()[1]))['rows'][0][3],'Open')
    def test_target_ping_single(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        with patch('assessment.shutil.which',return_value='/usr/bin/ping'), patch('assessment.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout='reply',stderr='')) as run:
            self.assertEqual(a.target_ping('192.0.2.10')['rows'][0][1],'192.0.2.10'); self.assertEqual(run.call_args.args[0][-1],'192.0.2.10'); self.assertEqual(run.call_args.kwargs['timeout'],4)
        with self.assertRaises(ValueError): a.target_ping('192.0.2.0/24')
    def test_target_validation(self):
        for ip,port in [('127.0.0.0/24','443'),('127.0.0.1','1-10'),('0.0.0.0','80')]:
            with self.assertRaises(ValueError): a.target_tcp(ip,port)
    def test_head_local(self):
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(200); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Set-Cookie','secret=hidden'); self.end_headers()
            def log_message(self,*args): pass
        # Mock connection port restrictions for random ephemeral test port via local adapter.
        from unittest.mock import patch
        import http.client
        orig=http.client.HTTPConnection
        with HTTPServer(('127.0.0.1',0),Handler) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
            try:
                with patch('http.client.HTTPConnection',side_effect=lambda host,port,timeout:orig('127.0.0.1',server.server_port,timeout=timeout)):
                    data=a.web_headers('http://127.0.0.1/')
                self.assertIn(['x-content-type-options','nosniff','Header declaration'],data['rows']); self.assertNotIn('secret=hidden',str(data))
            finally: server.shutdown();t.join()
    def test_url_validation(self):
        for url in ['file:///etc/passwd','http://a:b@example.com/','http://example.com/?token=secret','http://example.com:25/']:
            with self.assertRaises(ValueError): a.web_headers(url)
    def test_sbom(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'sbom.json'; path.write_text(json.dumps({'bomFormat':'CycloneDX','components':[{'name':'Demo','version':'1.0'}]})); self.assertEqual(a.sbom_evidence(path)['rows'][0][:2],['Demo','1.0'])
    def test_pdf(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'report.pdf'; write_pdf(a.result('Test < &',['Field','Value'],[['example','<tag> & text'],['long','a'*12000]],'Scope','Sample'),path); self.assertTrue(path.read_bytes().startswith(b'%PDF'))
    @unittest.skipUnless(os.name=='posix' and 'sh' in shells(),'POSIX shell required')
    def test_pty_job_control(self):
        with tempfile.TemporaryDirectory() as d:
            session=TerminalSession(shells()['sh'],d)
            try:
                session.write(b'printf "TTY:%s\\n" "$(test -t 0 && echo yes)"\n'); deadline=time.monotonic()+5; out=b''
                while time.monotonic()<deadline and b'TTY:yes' not in out:
                    part=session.read();out+=part or b'';time.sleep(.02)
                self.assertIn(b'TTY:yes',out); self.assertNotIn(b'no job control',out); self.assertNotIn(b'Inappropriate ioctl',out)
                session.resize(30,100)
            finally: session.close()
