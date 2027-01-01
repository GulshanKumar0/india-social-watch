import json, re, tempfile, threading, time, unittest, urllib.request, urllib.error
from pathlib import Path
import isw

class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store=isw.Store(Path(self.tmp.name))
    def tearDown(self): self.tmp.cleanup()
    def test_keyword_matching(self):
        self.assertEqual(isw.match_terms("Police: ILLEGAL WEAPON recovered; कट्टा", ["illegal weapon","कट्टा","missing"]),["illegal weapon","कट्टा"])
        self.assertEqual(isw.keywords_from(["Police","police"," कट्टा "]),["Police","कट्टा"])
    def test_safety_and_redaction(self):
        self.assertIsNone(isw.safe_excerpt("for sale, DM me"))
        self.assertIsNone(isw.safe_excerpt("Police news. For sale, DM me."))
        text=isw.safe_excerpt("Police reported a seizure. https://example.com/info @handle +91 1234567890 test@example.com")
        self.assertIn("[link removed]",text)
        self.assertNotIn("@handle",text)
        self.assertNotIn("1234567890",text)
        self.assertNotIn("test@example.com",text)
    def test_dedup_review_and_mode_separation(self):
        self.assertTrue(self.store.add("X","1","Police report: illegal weapon seized",["illegal weapon"],isw.now(),"live"))
        self.assertFalse(self.store.add("X","1","Police report: illegal weapon seized",["illegal weapon"],isw.now(),"live"))
        self.assertTrue(self.store.add("X","1","Police report: illegal weapon seized",["illegal weapon"],isw.now(),"demo"))
        rows,total=self.store.results("live"); self.assertEqual(total,1)
        self.store.review(rows[0]["id"],True)
        self.assertTrue(self.store.results("live")[0][0]["reviewed"])
        self.assertEqual(self.store.results("demo")[0][0]["reviewed"],False)
    def test_config_validation(self):
        with self.assertRaises(ValueError): self.store.save_connector("X",{"sources":["abc OR from:other"],"authorized":True})
        with self.assertRaises(ValueError): self.store.save_connector("X",{"sources":["example_news"]})
        self.store.save_connector("X",{"sources":["example_news"],"token":"test-token","authorized":True})
        cfg=self.store.public_config(); self.assertTrue(cfg["connectors"]["X"]["token_configured"]); self.assertNotIn("test-token",json.dumps(cfg))
        if isw.sys.platform!="win32": self.assertFalse((self.store.root/"api_tokens.dpapi").exists())
    def test_mock_x(self):
        calls=[]
        def http(url,params,token):
            calls.append((url,params,token));return {"data":[{"id":"1","text":"Police report: weapon","created_at":"2027-01-01T05:00:00Z"}]}
        rows=list(isw.x_posts({"sources":["org_news","police_org"]},"test",threading.Event(),http))
        self.assertEqual(len(rows),1);self.assertIn("from:org_news",calls[0][1]["query"])
        self.assertIn("from:police_org",calls[0][1]["query"]);self.assertEqual(calls[0][2],"test")
    def test_mock_facebook(self):
        calls=[]
        def http(url,params,token):
            calls.append((url,params,token));return {"data":[{"id":"123_456","message":"Police bulletin","created_time":"2027-01-01T00:00:00Z"},{"id":"no-text"}]}
        rows=list(isw.facebook_posts({"sources":["123"],"version":"v24.0"},"test",threading.Event(),http))
        self.assertEqual(len(rows),1);self.assertEqual(calls[0][0],"https://graph.facebook.com/v24.0/123/posts")
    def test_mock_telegram_allowlist_and_offset(self):
        calls=[]
        def http(url,params,token=None):
            calls.append(params);return {"ok":True,"result":[
              {"update_id":1,"channel_post":{"chat":{"type":"channel","id":-1001234,"username":"org"},"message_id":1,"date":1798761600,"text":"Police bulletin"}},
              {"update_id":2,"channel_post":{"chat":{"type":"channel","id":-1009999,"username":"other"},"message_id":2,"date":1798761600,"text":"Police bulletin"}},
              {"update_id":3,"message":{"chat":{"type":"private","id":1},"text":"Do not retain"}},
              {"update_id":4,"channel_post":{"chat":{"type":"channel","id":-1001234},"message_id":3,"text":"Private channel"}},
              {"update_id":5,"channel_post":{"chat":{"type":"channel","id":-1001234,"username":"org"},"message_id":4,"text":"Forwarded post","forward_origin":{"type":"user"}}}
            ]}
        c={"sources":["-1001234"]};stop=threading.Event()
        rows=list(isw.telegram_posts(c,"test",stop,self.store,http))
        self.assertEqual(len(rows),1)
        list(isw.telegram_posts(c,"test",stop,self.store,http))
        self.assertEqual(calls[1]["offset"],6)
    def test_demo_monitor_and_scheduler(self):
        m=isw.Monitor(self.store)
        m.start("demo",False); m.worker.join(3)
        self.assertFalse(m.snapshot()["running"])
        self.assertEqual(self.store.results("demo")[1],6)
        m.start("demo",True)
        for _ in range(100):
            if m.snapshot()["next_scan"]:break
            time.sleep(.01)
        self.assertIsNotNone(m.snapshot()["next_scan"])
        m.halt();m.worker.join(3);self.assertFalse(m.snapshot()["running"])
        self.assertEqual(self.store.results("demo")[1],6)
    def test_live_refused_without_credentials(self):
        with self.assertRaises(ValueError): isw.Monitor(self.store).start("live",False)
    def test_csv_injection_protection(self):
        raw=isw.csv_bytes([{"platform":"X","text":"=1+1","terms":["@abc"],"published":"2027","collected":"2027","reviewed":False,"mode":"demo"}]).decode("utf-8-sig")
        self.assertIn("'=1+1",raw);self.assertIn("'@abc",raw)
    def test_http_security_and_flow(self):
        m=isw.Monitor(self.store);server=isw.make_server(self.store,m,0)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            with urllib.request.urlopen(base+"/",timeout=3) as r:
                html=r.read().decode()
            token=re.search(r'const NONCE="([^"]+)"',html).group(1)
            self.assertNotEqual(token,"__SESSION_NONCE__")
            with self.assertRaises(urllib.error.HTTPError) as e: urllib.request.urlopen(base+"/api/state?mode=demo",timeout=3)
            self.assertEqual(e.exception.code,403)
            def call(path,data=None,origin=None,host=None):
                h={"X-ISW-Token":token}
                if origin:h["Origin"]=origin
                if host:h["Host"]=host
                if data is not None:h["Content-Type"]="application/json"
                q=urllib.request.Request(base+path,data=None if data is None else json.dumps(data).encode(),headers=h)
                with urllib.request.urlopen(q,timeout=3) as r:return json.load(r)
            self.assertEqual(call("/api/state?mode=demo")["total"],0)
            with self.assertRaises(urllib.error.HTTPError):call("/api/preferences",{"keywords":["x"]},origin="https://evil.example")
            with self.assertRaises(urllib.error.HTTPError):call("/api/state?mode=demo",host="evil.example")
            call("/api/run",{"mode":"demo","continuous":False});m.worker.join(3)
            self.assertEqual(call("/api/state?mode=demo")["total"],6)
            call("/api/shutdown",{})
        finally:
            server.shutdown();server.server_close();thread.join(2)
if __name__=="__main__": unittest.main(verbosity=2)
