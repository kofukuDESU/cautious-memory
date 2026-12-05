import importlib.util, sys, tempfile, unittest, threading, socket
from pathlib import Path
from unittest.mock import patch, Mock
p=Path(__file__).with_name('qwen7_fixed.py')
if not p.exists(): p=Path(__file__).with_name('proxy-pipeline.py')
spec=importlib.util.spec_from_file_location('pipeline',p); m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        m.STOP.clear(); m.DEADLINE=None; m.SUMMARY.clear()
    def test_existing_selftest(self): self.assertEqual(m.run_self_test(),0)
    def test_14mb_source(self):
        r=Mock();r.__enter__=Mock(return_value=r);r.__exit__=Mock(return_value=False)
        r.iter_content.return_value=iter([b'x'*14329865])
        with patch.object(m.requests,'get',return_value=r):
            ok,body=m.fetch_once('https://example.invalid/');self.assertTrue(ok);self.assertEqual(len(body),14329865)
    def test_over_limit(self):
        r=Mock();r.__enter__=Mock(return_value=r);r.__exit__=Mock(return_value=False);r.iter_content.return_value=iter([b'x'*20])
        with patch.object(m.requests,'get',return_value=r),patch.object(m,'MAX_SUB_BYTES',10):
            ok,msg=m.fetch_once('https://example.invalid/');self.assertFalse(ok);self.assertIn('10-byte size cap',msg)
    def test_failed_fetch_preserves_all(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); a=base/'ALIVE';l=base/'logs';a.mkdir();l.mkdir();(a/'all.txt').write_text('previous')
            with patch.object(m,'ALIVE_DIR',a),patch.object(m,'LOG_DIR',l),patch.object(m,'load_urls',return_value=(['https://example.invalid'],[])),patch.object(m,'fetch_once',return_value=(False,'HTTPError: HTTP 404')):
                self.assertEqual(m.run_source_fetch(),[]);self.assertEqual((a/'all.txt').read_text(),'previous');self.assertIn('404',(l/'failed.txt').read_text())
    def test_endpoint_details_survive_budget(self):
        with patch.object(m,'_probe_one',return_value=m.ProbeOutcome(False,kind='conn',detail='example refusal')),patch.object(m,'ENDPOINT_BUDGET',1),patch.object(m.time,'monotonic',side_effect=[0,0,2]):
            r=m.endpoint_check(None);self.assertIn('example refusal',r.detail);self.assertIn('time budget',r.detail)
    def test_endpoint_provider_diversity(self):
        good=lambda t,u,e,*a:m.ProbeOutcome(True,url=u,status=e)
        with patch.object(m,'_probe_one',side_effect=good):
            r=m.endpoint_check(None);self.assertTrue(r.ok);self.assertEqual(r.confirmed,2)
    def test_partial_and_zero_preserve(self):
        uri='vless://11111111-2222-3333-4444-555555555555@example.com:443';pairs=[(uri,m.parse_config(uri))]
        for limit,alive in [(1,True),(0,False),(0,True)]:
            with tempfile.TemporaryDirectory() as d:
                a=Path(d)/'ALIVE';l=Path(d)/'logs';a.mkdir();l.mkdir();(a/'working.txt').write_text('previous')
                args=m.build_arg_parser().parse_args(['--limit',str(limit),'--workers','1'])
                outcome=m.Outcome(alive,reason='PASS' if alive else 'ENDPOINT_FAILED')
                m.SUMMARY.clear()
                with patch.object(m,'ALIVE_DIR',a),patch.object(m,'LOG_DIR',l),patch.object(m,'test_worker',return_value=outcome): m.run_tests(pairs,True,False,args)
                if limit or not alive: self.assertEqual((a/'working.txt').read_text(),'previous');self.assertTrue((a/'working.partial.txt').exists());self.assertFalse(m.SUMMARY['publishable'])
                else: self.assertIn(uri,(a/'working.txt').read_text());self.assertTrue(m.SUMMARY['publishable'])
    def test_loopback_socks_transport(self):
        for backend in ['builtin']+(['pysocks'] if m.pysocks_available() else []):
            with self.subTest(backend=backend),socket.socket() as server:
                server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(4);port=server.getsockname()[1];errors=[]
                def serve():
                    try:
                        conn,_=server.accept()
                        with conn:
                            conn.settimeout(3);h=m._recv_exact(conn,2);m._recv_exact(conn,h[1]);conn.sendall(b'\x05\x00');h=m._recv_exact(conn,4)
                            n={1:4,4:16}.get(h[3]);n=m._recv_exact(conn,1)[0] if h[3]==3 else n;m._recv_exact(conn,n+2);conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50');data=b''
                            while b'\r\n\r\n' not in data: data+=conn.recv(4096)
                            conn.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                    except Exception as e: errors.append(e)
                th=threading.Thread(target=serve,daemon=True);th.start()
                with patch.object(m,'SOCKS_IMPL',backend),m.make_transport(port) as t:
                    r=t.get('http://example.invalid/',timeout=2);self.assertEqual(r.status_code,204)
                th.join(4);self.assertFalse(errors)
if __name__=='__main__': unittest.main()
