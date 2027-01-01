"""India Social Watch: local, approved-public-source monitoring."""
from __future__ import annotations
import argparse, base64, csv, ctypes, datetime as dt, hashlib, io, json
import os, re, secrets, sqlite3, sys, threading, time, unicodedata
import urllib.parse, urllib.request, urllib.error, webbrowser
from pathlib import Path
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.1.0"
PLATFORMS = ("Facebook", "X", "Telegram")
DEFAULT_TERMS = ["illegal weapon", "desi katta", "अवैध हथियार", "कट्टा", "অবৈধ অস্ত্র", "অবৈধ অস্ত্ৰ"]
DEFAULT_CONFIG = {
    "keywords": DEFAULT_TERMS, "platforms": list(PLATFORMS),
    "interval": 15, "retention": 30,
    "connectors": {"Facebook": {"sources": [], "version": "v24.0"},
                   "X": {"sources": []}, "Telegram": {"sources": []}},
}
SAMPLE_POSTS = [
    ("X", "s1", "Illustrative police bulletin: an illegal weapon was seized during a public safety operation."),
    ("Facebook", "s2", "Illustrative news update: police reported recovering a desi katta during an investigation."),
    ("Telegram", "s3", "उदाहरण समाचार: पुलिस ने अवैध हथियार की बरामदगी की जानकारी साझा की।"),
    ("X", "s4", "उदाहरण जन सुरक्षा सूचना: कट्टा मिलने की खबर की जांच चल रही है।"),
    ("Facebook", "s5", "Illustrative awareness post: report suspected illegal weapon activity to the appropriate authorities."),
    ("Telegram", "s6", "Illustrative community bulletin: prevention of illegal weapon possession and safe reporting."),
    ("Facebook", "s7", "নমুনা সংবাদ: পুলিশ অবৈধ অস্ত্র উদ্ধারের তথ্য জানিয়েছে।"),
    ("X", "s8", "নমুনা জননিরাপত্তা প্রতিবেদন: অবৈধ অস্ত্র নিয়ে তদন্ত চলছে।"),
    ("Telegram", "s9", "নমুনা সতর্কতা: অবৈধ অস্ত্র সম্পর্কে পুলিশকে জানান।"),
    ("Facebook", "s10", "নমুনা বাতৰি: আৰক্ষীয়ে অবৈধ অস্ত্ৰ উদ্ধাৰৰ তথ্য প্ৰকাশ কৰিছে।"),
    ("X", "s11", "নমুনা জনসুৰক্ষা প্ৰতিবেদন: অবৈধ অস্ত্ৰ সন্দৰ্ভত তদন্ত চলি আছে।"),
    ("Telegram", "s12", "নমুনা সতৰ্কবাণী: অবৈধ অস্ত্ৰৰ বিষয়ে আৰক্ষীক জনাওক।"),
]

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
def normalized_text(v):
    # Remove invisible format controls without splitting Indic conjuncts.
    return "".join(c for c in unicodedata.normalize("NFKC", str(v or "")) if unicodedata.category(c) != "Cf")
def norm(v):
    return " ".join(normalized_text(v).casefold().split())
def clean_text(v, max_len=3000):
    return " ".join("".join(c if c.isprintable() else " " for c in normalized_text(v)).split())[:max_len]
def keywords_from(value):
    if not isinstance(value, list):
        raise ValueError("Keywords must be a list.")
    result = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("Keywords must be text.")
        item = clean_text(item, 100).strip()
        if item and norm(item) not in {norm(x) for x in result}:
            result.append(item)
    if len(result) > 30:
        raise ValueError("Maximum 30 keywords.")
    return result

def match_terms(text, terms):
    hay = norm(text)
    return [term for term in terms if norm(term) in hay]

# Keep results focused on public-safety reporting. Avoid retaining direct
# transaction offers, contact details, identifiers, payment handles or links.
SOLICITATION = re.compile(r"\b(?:for\s+sale|dm\s+(?:me|for|us)|inbox\s+(?:me|for|us)|buy\s+now|order\s+now|contact\s+for|price\s*[:=]|delivery\s+(?:available|charges?)|cash\s+on\s+delivery|whatsapp\s*(?:me|us|at|on)|selling\s+now|seller\s+contact)\b|(?:बेचने\s+के\s+लिए|खरीदने\s+के\s+लिए|ऑर्डर\s+करें|कीमत\s*[:=]|বিক্রির\s+জন্য|কিনতে\s+চাই|অর্ডার\s+করুন|দাম\s*[:=]|বিক্ৰীৰ\s+বাবে|কিনিব\s+বিচাৰে|অৰ্ডাৰ\s+কৰক|মূল্য\s*[:=])", re.I)
REPORT_CONTEXT = re.compile(r"\b(?:police|public\s+safety|seiz(?:e|ed|ure)|recover(?:ed|y)|arrest(?:ed|s)?|investigat(?:ion|ed|ing)|bulletin|report(?:ed|s|ing)?|news|awareness|authorit(?:y|ies)|court|law\s+enforcement|prevention|alert|advisory)\b|(?:पुलिस|बरामद|गिरफ्तार|समाचार|सूचना|जांच|सुरक्षा|न्यायालय|रिपोर्ट|পুলিশ|সংবাদ|প্রতিবেদন|উদ্ধার|গ্রেপ্তার|তদন্ত|নিরাপত্তা|সতর্কতা|আদালত|আৰক্ষী|বাতৰি|প্ৰতিবেদন|উদ্ধাৰ|গ্ৰেপ্তাৰ|তদন্ত|সুৰক্ষা|সতৰ্কবাণী|আদালত)", re.I)
URL_PATTERN = re.compile(r"https?://\S+|www\.\S+|(?:t\.me|wa\.me|bit\.ly|x\.com|facebook\.com)/\S+", re.I)
EMAIL_PATTERN = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
HANDLE_PATTERN = re.compile(r"(?<!\w)@[\w.]{2,}")
PHONE_PATTERN = re.compile(r"(?<!\w)(?:\+?\d[\s().-]*){7,15}(?!\w)")

def safe_excerpt(text):
    text = clean_text(text, 5000)
    if not text or SOLICITATION.search(text) or re.search(r"\b(?:price|rate|cost)\s*[:=]\s*(?:₹|Rs\.?|INR|USD|\$)?\s*\d|(?:₹|Rs\.?|INR|USD|\$)\s*\d+.*(?:dm|contact|inbox|order)",text,re.I) or not REPORT_CONTEXT.search(text):
        return None
    text = URL_PATTERN.sub("[link removed]", text)
    text = EMAIL_PATTERN.sub("[contact removed]", text)
    text = HANDLE_PATTERN.sub("[handle removed]", text)
    text = PHONE_PATTERN.sub("[number removed]", text)
    return text[:450]

def validated_sources(platform, value):
    if not isinstance(value, list):
        raise ValueError("Enter the approved institutional source identifiers.")
    patterns = {"Facebook": r"[0-9]{3,30}", "X": r"[A-Za-z0-9_]{1,15}",
                "Telegram": r"-100[0-9]{3,18}"}
    items = []
    for raw in value:
        if not isinstance(raw, str): raise ValueError("Source identifier must be text.")
        val = raw.strip()
        if platform == "X": val = val.lstrip("@")
        if not val: continue
        if not re.fullmatch(patterns[platform], val):
            raise ValueError(f"Invalid {platform} source identifier.")
        if val.lower() not in {x.lower() for x in items}: items.append(val)
    if len(items) > 10:
        raise ValueError("Maximum 10 approved institutional sources per platform.")
    return items

class SecretVault:
    """DPAPI current-user encrypted token storage on Windows; RAM-only elsewhere."""
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.values = {}
        if sys.platform == "win32" and self.path.exists():
            try:
                encrypted = base64.b64decode(self.path.read_bytes(), validate=True)
                self.values = json.loads(self._dpapi(encrypted, decrypt=True).decode("utf-8"))
                if not isinstance(self.values, dict): self.values = {}
            except Exception:
                self.values = {}
                self.load_error = True
    @staticmethod
    def _dpapi(data, decrypt=False):
        from ctypes import wintypes
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]
        inbuf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        a = DATA_BLOB(len(data), ctypes.cast(inbuf, ctypes.POINTER(ctypes.c_ubyte)))
        b = DATA_BLOB()
        crypt = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p
        fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
        fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                       ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
        fn.restype = wintypes.BOOL
        if not fn(ctypes.byref(a), None, None, None, None, 1, ctypes.byref(b)):
            raise OSError("Windows could not protect or unlock API credentials.")
        try:
            return ctypes.string_at(b.pbData, b.cbData)
        finally:
            kernel.LocalFree(ctypes.cast(b.pbData, ctypes.c_void_p))
    def get(self, platform):
        with self.lock: return self.values.get(platform, "")
    def set(self, platform, token=None, remove=False):
        with self.lock:
            proposed = dict(self.values)
            if remove: proposed.pop(platform, None)
            elif token: proposed[platform] = token
            if sys.platform == "win32":
                encrypted = self._dpapi(json.dumps(proposed, ensure_ascii=False).encode("utf-8"))
                tmp = self.path.with_suffix(".tmp")
                tmp.write_bytes(base64.b64encode(encrypted))
                os.replace(tmp, self.path)
            self.values = proposed

class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = self.root / "socialwatch.sqlite3"
        self.lock = threading.RLock()
        with self.conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS results (
              id TEXT PRIMARY KEY, platform TEXT NOT NULL, text TEXT NOT NULL, terms TEXT NOT NULL,
              published TEXT NOT NULL, collected TEXT NOT NULL, reviewed INTEGER NOT NULL DEFAULT 0,
              mode TEXT NOT NULL CHECK(mode IN ('demo','live'))
            );
            CREATE INDEX IF NOT EXISTS results_mode_time ON results(mode, collected DESC);
            """)
            c.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", ("config",json.dumps(DEFAULT_CONFIG,ensure_ascii=False)))
        self.vault = SecretVault(self.root/"api_tokens.dpapi")
    @contextmanager
    def conn(self):
        c=sqlite3.connect(self.db,timeout=8)
        c.row_factory=sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()
    def get(self,key,default=None):
        with self.lock, self.conn() as c:
            r=c.execute("SELECT value FROM settings WHERE key=?",(key,)).fetchone()
            return json.loads(r["value"]) if r else default
    def set(self,key,value):
        with self.lock,self.conn() as c:
            c.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,json.dumps(value,ensure_ascii=False)))
    def config(self):
        return self.get("config",DEFAULT_CONFIG)
    def public_config(self):
        cfg=self.config()
        for p in PLATFORMS:
            cfg["connectors"][p]["token_configured"]=bool(self.vault.get(p))
        return cfg
    def save_preferences(self, data):
        with self.lock:
            cfg=self.config()
            if "keywords" in data: cfg["keywords"]=keywords_from(data["keywords"])
            if "platforms" in data:
                if not isinstance(data["platforms"],list): raise ValueError("Select platforms.")
                cfg["platforms"]=[p for p in PLATFORMS if p in data["platforms"]]
            if "interval" in data:
                if data["interval"] not in (15,30,60): raise ValueError("Invalid scan interval.")
                cfg["interval"]=data["interval"]
            if "retention" in data:
                if data["retention"] not in (7,30,90): raise ValueError("Invalid retention period.")
                cfg["retention"]=data["retention"]
            self.set("config",cfg)
    def save_connector(self, platform, data):
        if platform not in PLATFORMS: raise ValueError("Unknown platform.")
        if data.get("authorized") is not True:
            raise ValueError("Confirm approved public institutional sources and API permissions.")
        sources=validated_sources(platform,data.get("sources",[]))
        token=data.get("token","")
        if not isinstance(token,str) or len(token)>2048 or any(c.isspace() for c in token):
            raise ValueError("Enter an API credential without whitespace.")
        if platform=="Telegram" and token and not re.fullmatch(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,120}", token):
            raise ValueError("Invalid Telegram bot token format.")
        version=data.get("version","v24.0")
        if platform=="Facebook" and not isinstance(version,str): raise ValueError("Invalid Graph API version.")
        if platform=="Facebook" and not re.fullmatch(r"v[0-9]{1,2}\.[0-9]{1,2}",version):
            raise ValueError("Graph API version format: v24.0.")
        with self.lock:
            cfg=self.config()
            current=cfg["connectors"][platform]
            current["sources"]=sources
            if platform=="Facebook": current["version"]=version
            self.vault.set(platform,token,remove=data.get("remove_token") is True)
            self.set("config",cfg)
    def add(self, platform, raw_id, text, terms, published, mode):
        excerpt=safe_excerpt(text)
        if excerpt is None: return False
        matched=match_terms(excerpt,terms)
        if not matched: return False
        digest=hashlib.sha256((mode+"\0"+platform+"\0"+str(raw_id)).encode()).hexdigest()
        published=clean_text(published,40) or now()
        with self.lock,self.conn() as c:
            res=c.execute("INSERT OR IGNORE INTO results VALUES (?,?,?,?,?,?,0,?)",
                          (digest, platform, excerpt, json.dumps(matched,ensure_ascii=False),published,now(),mode))
            return res.rowcount==1
    def results(self, mode):
        if mode not in ("demo","live"): raise ValueError("Unknown result mode.")
        cfg=self.config()
        cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=cfg["retention"])).isoformat(timespec="seconds")
        with self.lock,self.conn() as c:
            c.execute("DELETE FROM results WHERE collected < ?",(cutoff,))
            rows=c.execute("SELECT * FROM results WHERE mode=? ORDER BY collected DESC,published DESC LIMIT 1000",(mode,)).fetchall()
            total=c.execute("SELECT count(*) FROM results WHERE mode=?",(mode,)).fetchone()[0]
        return [dict(row,terms=json.loads(row["terms"]),reviewed=bool(row["reviewed"])) for row in rows],total
    def topic_summary(self):
        data=self.get("topic_summary",{"items":[],"as_of":None})
        as_of=data.get("as_of")
        if as_of:
            try:
                cutoff=dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=self.config()["retention"])
                if dt.datetime.fromisoformat(as_of) < cutoff:
                    data={"items":[],"as_of":None}
                    self.set("topic_summary",data)
            except (ValueError,TypeError):
                data={"items":[],"as_of":None}
        return data
    def review(self, id, reviewed):
        if not isinstance(id,str) or not re.fullmatch(r"[a-f0-9]{64}",id):
            raise ValueError("Invalid result.")
        with self.lock,self.conn() as c:
            c.execute("UPDATE results SET reviewed=? WHERE id=?",(int(bool(reviewed)),id))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise urllib.error.HTTPError("",403,"Redirect blocked",None,None)
OPENER=urllib.request.build_opener(NoRedirect)
class APIError(Exception): pass

def get_json(url, params, token=None):
    if params: url += "?" + urllib.parse.urlencode(params)
    hdr={"Accept":"application/json","User-Agent":"IndiaSocialWatch/1.1"}
    if token: hdr["Authorization"]="Bearer "+token
    req=urllib.request.Request(url,headers=hdr,method="GET")
    try:
        with OPENER.open(req,timeout=12) as resp:
            if resp.status != 200: raise APIError(f"HTTP {resp.status}")
            data=resp.read(2*1024*1024+1)
            if len(data)>2*1024*1024: raise APIError("Response exceeded the configured size limit.")
            return json.loads(data)
    except urllib.error.HTTPError as exc:
        status=exc.code
        if status in (401,403): raise APIError(f"HTTP {status}: check token, source access and permissions.") from None
        if status==429: raise APIError("HTTP 429: quota or rate limit reached; wait before scanning again.") from None
        if status==409: raise APIError("HTTP 409: check that no webhook or other client is polling this bot.") from None
        raise APIError(f"HTTP {status}: platform request failed.") from None
    except (urllib.error.URLError,TimeoutError,ValueError,UnicodeError,OSError):
        raise APIError("Network, TLS or API response error. Verify network and platform configuration.") from None

def inspect_response(obj):
    if not isinstance(obj,dict) or obj.get("error") or (obj.get("errors") and not obj.get("data")):
        raise APIError("API returned an error or insufficient permissions.")

def facebook_posts(conn, token, stop, http=get_json):
    for page in conn["sources"]:
        if stop.is_set(): break
        data=http(f"https://graph.facebook.com/{conn['version']}/{page}/posts",
                  {"fields":"id,message,created_time","limit":25},token)
        inspect_response(data)
        for p in data.get("data",[]):
            if stop.is_set(): return
            if isinstance(p,dict) and p.get("id") and p.get("message"):
                yield str(p["id"]),p["message"],p.get("created_time","")

def x_posts(conn,token,stop,http=get_json):
    if stop.is_set(): return
    # Approved institutions only; local keyword matching avoids unrestricted search.
    query="("+" OR ".join("from:"+s for s in conn["sources"])+") -is:retweet"
    data=http("https://api.x.com/2/tweets/search/recent",
              {"query":query,"max_results":50,"tweet.fields":"created_at"},token)
    inspect_response(data)
    for p in data.get("data",[]) or []:
        if stop.is_set(): return
        if isinstance(p,dict) and p.get("id") and p.get("text"):
            yield str(p["id"]),p["text"],p.get("created_at","")

def telegram_posts(conn,token,stop,store,http=get_json):
    if stop.is_set(): return
    key="telegram_offset_"+hashlib.sha256(token.encode()).hexdigest()[:20]
    offset=int(store.get(key,0))
    params={"timeout":1,"limit":100,"allowed_updates":json.dumps(["channel_post"])}
    if offset: params["offset"]=offset
    data=http("https://api.telegram.org/bot"+token+"/getUpdates",params)
    if not isinstance(data,dict) or data.get("ok") is not True: raise APIError("Telegram rejected the request.")
    high=offset
    for u in data.get("result",[]):
        if stop.is_set(): break
        if not isinstance(u,dict): continue
        if isinstance(u.get("update_id"),int): high=max(high,u["update_id"]+1)
        p=u.get("channel_post") or {}
        chat=p.get("chat") or {}
        if chat.get("type")!="channel" or not chat.get("username") or str(chat.get("id")) not in conn["sources"]: continue
        if p.get("is_automatic_forward") or p.get("forward_origin"): continue
        text=p.get("text") or p.get("caption")
        if not text or not p.get("message_id"): continue
        try: published=dt.datetime.fromtimestamp(p.get("date",0),dt.timezone.utc).isoformat(timespec="seconds")
        except (ValueError,TypeError,OverflowError,OSError): published=""
        yield f"{chat['id']}:{p['message_id']}",text,published
    if not stop.is_set() and high>offset: store.set(key,high)

def topic_terms(terms):
    # Ordinary topic phrases only: no handles, URLs, phone numbers, query operators or IDs.
    if not terms or len(terms)>10:
        raise ValueError("Topic trends use 1–10 keywords per scan.")
    for term in terms:
        if not term or len(term)>100 or not all(
            c.isspace() or c in "-‐‑" or unicodedata.category(c).startswith(("L","M"))
            for c in term):
            raise ValueError("Topic trends accept ordinary words and phrases only, not account handles, identifiers or query operators.")
    return terms

def x_topic_counts(terms, token, stop, http=get_json):
    topics=topic_terms(terms)
    for term in topics:
        if stop.is_set(): return
        # Count endpoint returns totals only; never request or persist posts/users.
        query='"'+term+'" -is:retweet'
        data=http("https://api.x.com/2/tweets/counts/recent",
                  {"query":query,"granularity":"day"},token)
        inspect_response(data)
        if data.get("errors"):
            raise APIError("X returned an incomplete topic count.")
        meta=data.get("meta") or {}
        if meta.get("next_token") or meta.get("pagination_token"):
            raise APIError("X returned a paginated count; this incomplete total was not saved.")
        value=meta.get("total_post_count",meta.get("total_tweet_count"))
        if value is None:
            buckets=data.get("data")
            if not isinstance(buckets,list): raise APIError("Unexpected count response.")
            counts=[b.get("post_count",b.get("tweet_count")) for b in buckets if isinstance(b,dict)]
            if len(counts)!=len(buckets) or not all(type(v) is int and v>=0 for v in counts):
                raise APIError("Unexpected count response.")
            value=sum(counts)
        if type(value) is not int or value<0: raise APIError("Unexpected count response.")
        yield {"keyword":term,"count":value}

class Monitor:
    def __init__(self,store):
        self.store=store
        self.lock=threading.RLock()
        self.stop=threading.Event()
        self.worker=None
        self.state={"running":False,"message":"Ready to scan","last_scan":None,
                    "next_scan":None,"mode":"demo","continuous":False,"new_matches":0,
                    "health":{p:{"status":"Not configured","detail":"No live scan yet"} for p in PLATFORMS}}
    def snapshot(self):
        with self.lock: return json.loads(json.dumps(self.state))
    def change(self,**fields):
        with self.lock: self.state.update(fields)
    def health(self,p,status,detail):
        with self.lock: self.state["health"][p]={"status":status,"detail":detail}
    def start(self,mode,continuous):
        if mode not in ("demo","live","topic"): raise ValueError("Invalid scan mode.")
        cfg=self.store.config()
        if not cfg["keywords"] or (mode!="topic" and not cfg["platforms"]):
            raise ValueError("Choose at least one keyword and platform.")
        if mode=="topic":
            topic_terms(cfg["keywords"])
            if not self.store.vault.get("X"):
                raise ValueError("Configure the X bearer token for topic trends; no handles are needed.")
        if mode=="live" and not any(cfg["connectors"][p]["sources"] and self.store.vault.get(p) for p in cfg["platforms"]):
            raise ValueError("Configure at least one permitted platform with sources and API token.")
        with self.lock:
            if self.worker and self.worker.is_alive(): raise ValueError("A scan is already running.")
            self.stop.clear()
            self.change(running=True,message="Scanning…",mode=mode,continuous=continuous,next_scan=None)
            self.worker=threading.Thread(target=self._loop,args=(mode,continuous),daemon=True)
            self.worker.start()
    def _loop(self,mode,continuous):
        try:
            while not self.stop.is_set():
                cfg=self.store.config()
                total=0; failures=0; scanned=0
                self.change(message="Scanning…",next_scan=None)
                if mode=="demo":
                    for p,id,text in SAMPLE_POSTS:
                        if self.stop.is_set(): break
                        if p in cfg["platforms"]:
                            total+=self.store.add(p,id,text,cfg["keywords"],now(),mode)
                    scanned=len(cfg["platforms"])
                elif mode=="topic":
                    scanned=1
                    token=self.store.vault.get("X")
                    try:
                        if not token: raise APIError("X token is not configured.")
                        self.health("X","Scanning","Counting recent topic matches; no post or user records collected.")
                        items=list(x_topic_counts(cfg["keywords"],token,self.stop))
                        if not self.stop.is_set():
                            self.store.set("topic_summary",{"items":items,"as_of":now()})
                            total=len(items)
                            self.health("X","OK","Aggregate topic counts received.")
                        else:
                            self.health("X","Stopped","Count scan interrupted; previous complete snapshot retained.")
                    except (APIError,ValueError) as exc:
                        failures+=1;self.health("X","Error",str(exc))
                    except Exception:
                        failures+=1;self.health("X","Error","Unexpected aggregate count response.")
                else:
                    for p in cfg["platforms"]:
                        if self.stop.is_set(): break
                        conn=cfg["connectors"][p]; token=self.store.vault.get(p)
                        if not token or not conn["sources"]:
                            self.health(p,"Not configured","Add token and approved sources.")
                            continue
                        scanned+=1; self.health(p,"Scanning","Checking configured sources.")
                        try:
                            gen=(facebook_posts(conn,token,self.stop) if p=="Facebook" else
                                 x_posts(conn,token,self.stop) if p=="X" else
                                 telegram_posts(conn,token,self.stop,self.store))
                            for rid,text,published in gen:
                                if self.stop.is_set(): break
                                total+=self.store.add(p,rid,text,cfg["keywords"],published,mode)
                            self.health(p,"Stopped" if self.stop.is_set() else "OK",
                                        "Scan interrupted" if self.stop.is_set() else "API response received")
                        except APIError as exc:
                            failures+=1; self.health(p,"Error",str(exc))
                        except Exception:
                            failures+=1; self.health(p,"Error","Unexpected platform response. Check source and token configuration.")
                status="Stopped" if self.stop.is_set() else ("Scan complete with errors" if failures else "Scan complete")
                if not scanned and mode=="live": status="No configured sources scanned"
                self.change(message=status,last_scan=now(),new_matches=total)
                if not continuous or self.stop.is_set(): break
                interval=cfg["interval"]*60
                self.change(message=("Waiting · last scan had errors" if failures else "Waiting for next scan"),
                            next_scan=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(seconds=interval)).isoformat(timespec="seconds"))
                if self.stop.wait(interval): break
        except Exception:
            self.change(message="Scan failed. Check local storage and configuration.")
        finally:
            self.change(running=False,next_scan=None)
            if self.stop.is_set(): self.change(message="Stopped")
    def halt(self):
        self.stop.set()
        if self.snapshot()["running"]: self.change(message="Stopping…")

def csv_bytes(rows):
    out=io.StringIO(newline="")
    w=csv.writer(out)
    w.writerow(["platform","matched_excerpt","matched_keywords","published_utc","collected_utc","review_status","mode"])
    def safe(v):
        v=str(v)
        return "'"+v if v.lstrip().startswith(("=","+","-","@")) else v
    for r in rows:
        w.writerow([safe(r["platform"]),safe(r["text"]),safe("; ".join(r["terms"])),safe(r["published"]),
                    safe(r["collected"]),"reviewed" if r["reviewed"] else "needs review",r["mode"]])
    return out.getvalue().encode("utf-8-sig")

class LocalServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True

def make_server(store,monitor,port=8766):
    from ui import HTML
    nonce=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        server_version="IndiaSocialWatch/1.1"
        sys_version=""
        def log_message(self,*args): pass
        def send_bytes(self,status,data,ctype,extra=None):
            self.send_response(status)
            self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            for k,v in (extra or {}).items(): self.send_header(k,v)
            self.end_headers()
            try: self.wfile.write(data)
            except (BrokenPipeError,ConnectionResetError): pass
        def js(self,status,obj):
            self.send_bytes(status,json.dumps(obj,ensure_ascii=False).encode(),"application/json; charset=utf-8")
        def valid(self,api=False):
            expected=f"127.0.0.1:{self.server.server_port}"
            if self.headers.get("Host")!=expected:
                self.js(403,{"error":"Local access only."}); return False
            if self.headers.get("Origin") not in (None,"http://"+expected):
                self.js(403,{"error":"Cross-origin access blocked."}); return False
            if api and not secrets.compare_digest(self.headers.get("X-ISW-Token",""),nonce):
                self.js(403,{"error":"Invalid local session. Reload the dashboard."}); return False
            return True
        def do_GET(self):
            path=urllib.parse.urlsplit(self.path)
            if not self.valid(api=path.path.startswith("/api/")): return
            if path.path=="/":
                self.send_bytes(200,HTML.replace("__SESSION_NONCE__",nonce).encode(),"text/html; charset=utf-8")
            elif path.path=="/api/state":
                mode=urllib.parse.parse_qs(path.query).get("mode",["demo"])[0]
                try:
                    rows,total=store.results(mode) if mode!="topic" else ([],0)
                    self.js(200,{"config":store.public_config(),"monitor":monitor.snapshot(),"results":rows,
                                 "total":total,"topic_summary":store.topic_summary() if mode=="topic" else None,
                                 "version":VERSION,"windows_vault":sys.platform=="win32"})
                except ValueError as e: self.js(400,{"error":str(e)})
            else: self.js(404,{"error":"Not found."})
        def do_POST(self):
            if not self.valid(api=True): return
            path=urllib.parse.urlsplit(self.path).path
            try:
                if self.headers.get("Content-Type","").split(";")[0]!="application/json":
                    return self.js(415,{"error":"JSON required."})
                size=int(self.headers.get("Content-Length","0"))
                if not 0<=size<=65536: return self.js(413,{"error":"Request too large."})
                data=json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data,dict): raise ValueError("Invalid request.")
                if path=="/api/preferences": store.save_preferences(data)
                elif path=="/api/connector":
                    store.save_connector(data.get("platform"),data)
                    monitor.health(data["platform"],"Not configured","Configuration updated; run a live scan to verify.")
                elif path=="/api/run":
                    monitor.start(data.get("mode"),data.get("continuous") is True)
                elif path=="/api/stop": monitor.halt()
                elif path=="/api/review": store.review(data.get("id"),data.get("reviewed"))
                elif path=="/api/export":
                    if data.get("mode")=="topic":
                        summary=store.topic_summary()
                        out=io.StringIO(newline="");w=csv.writer(out)
                        w.writerow(["keyword","recent_7_day_post_count_excluding_retweets","as_of_utc"])
                        for item in summary["items"]:
                            k=item["keyword"];w.writerow(["'"+k if k.lstrip().startswith(("=","+","-","@")) else k,item["count"],summary["as_of"]])
                        return self.send_bytes(200,out.getvalue().encode("utf-8-sig"),
                                           "text/csv; charset=utf-8",{"Content-Disposition":"attachment; filename=india-social-watch-topic-counts.csv"})
                    rows,_=store.results(data.get("mode"))
                    ids=data.get("ids")
                    if not isinstance(ids,list) or len(ids)>1000: raise ValueError("Invalid export selection.")
                    chosen=set(x for x in ids if isinstance(x,str))
                    return self.send_bytes(200,csv_bytes([r for r in rows if r["id"] in chosen]),
                                           "text/csv; charset=utf-8",{"Content-Disposition":"attachment; filename=india-social-watch.csv"})
                elif path=="/api/shutdown":
                    monitor.halt()
                    self.js(200,{"ok":True})
                    threading.Thread(target=self.server.shutdown,daemon=True).start()
                    return
                else: return self.js(404,{"error":"Not found."})
                self.js(200,{"ok":True})
            except (ValueError,TypeError,json.JSONDecodeError) as e:
                self.js(400,{"error":str(e)[:180]})
            except Exception:
                self.js(500,{"error":"Local operation failed. Check file permissions and configuration."})
    return LocalServer(("127.0.0.1",port),Handler)

def main():
    parser=argparse.ArgumentParser(description="India Social Watch local monitoring console")
    parser.add_argument("--no-browser",action="store_true")
    parser.add_argument("--port",type=int,default=8766)
    parser.add_argument("--data-dir",type=Path,default=None)
    args=parser.parse_args()
    root=args.data_dir or (Path(os.environ.get("LOCALAPPDATA",Path.home()/".local"/"share"))/"IndiaSocialWatch")
    store=Store(root); monitor=Monitor(store)
    try: server=make_server(store,monitor,args.port)
    except OSError: server=make_server(store,monitor,0)
    url=f"http://127.0.0.1:{server.server_port}/"
    print(f"India Social Watch v{VERSION}: {url}\nData: {root}\nUse Exit in the dashboard, or Ctrl+C here, to stop.",flush=True)
    if not args.no_browser: threading.Timer(.3,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: monitor.halt(); server.server_close()

if __name__=="__main__": main()
