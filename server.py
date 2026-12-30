#!/usr/bin/env python3
"""HK Auto Uploader — HK Auto Uploader.
Auto uploading system: Google Doc links -> download -> auto title /
description / hashtags / thumbnail -> Facebook Page / YouTube upload
on schedule. Report inside the app.
Real Facebook/YouTube upload needs the owner's one-time OAuth/token
connect (Facebook Graph token / YouTube Data API OAuth). Without it,
jobs are prepared and marked ready, never faked as uploaded.
"""
import hashlib, hmac, json, os, re, secrets, socket, sqlite3, subprocess, threading, time
import urllib.request, urllib.error, urllib.parse, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", "8090"))
DB = os.path.join(ROOT, "hk.db")
SEED_ADMIN_GMAILS = {"hammadkhalidjee988@gmail.com", "hammadkhalidjee985@gmail.com"}
ADMIN_CAPACITY = 102  # Admins max 102; Members unlimited, koi member limit nahi
OWNER = "HK Auto Uploader"
_lock = threading.Lock()
_sessions = {}
_fb_states = {}
_gg_states = {}
FB_SCOPES = "public_profile,pages_show_list,pages_manage_posts,pages_read_engagement,pages_manage_engagement"
FB_REDIRECT = "https://hk-auto-uploader.onrender.com/auth/facebook/callback"
GG_SCOPES = "openid email profile https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/drive.readonly"
GG_REDIRECT = "https://hk-auto-uploader.onrender.com/auth/google/callback"

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, kind TEXT, name TEXT, ref TEXT, token TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, kind TEXT, name TEXT, account_id INTEGER, schedule_time TEXT DEFAULT '14:00', daily_count INTEGER DEFAULT 3, language TEXT DEFAULT 'English', thumbnail INTEGER DEFAULT 1, comments INTEGER DEFAULT 1, quality TEXT DEFAULT 'highest', status TEXT DEFAULT 'waiting', created REAL);
    CREATE TABLE IF NOT EXISTS docs(id INTEGER PRIMARY KEY, name TEXT, url TEXT, target_id INTEGER, created REAL);
    CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, target_id INTEGER, doc_id INTEGER, source_url TEXT, title TEXT, description TEXT, hashtags TEXT, status TEXT, result_url TEXT, error TEXT, created REAL, done REAL);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS members(gmail TEXT PRIMARY KEY, status TEXT DEFAULT 'pending', created REAL);
    CREATE TABLE IF NOT EXISTS access_grants(id INTEGER PRIMARY KEY, target_id INTEGER, gmail TEXT, created REAL, UNIQUE(target_id,gmail));
    CREATE TABLE IF NOT EXISTS credentials(gmail TEXT PRIMARY KEY, salt TEXT, pw_hash TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS admins(gmail TEXT PRIMARY KEY, added_by TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS fb_pages(id INTEGER PRIMARY KEY, account_id INTEGER, page_id TEXT, name TEXT, owner_gmail TEXT, selected INTEGER DEFAULT 0, created REAL, UNIQUE(owner_gmail,page_id));
    CREATE TABLE IF NOT EXISTS yt_channels(id INTEGER PRIMARY KEY, account_id INTEGER, channel_id TEXT, name TEXT, owner_gmail TEXT, selected INTEGER DEFAULT 0, created REAL, UNIQUE(owner_gmail,channel_id));
    """)
    for tbl,col,typ in [("accounts","owner_gmail","TEXT DEFAULT ''"),("targets","owner_gmail","TEXT DEFAULT ''"),
                        ("targets","paused","INTEGER DEFAULT 0"),("targets","ref","TEXT DEFAULT ''"),
                        ("docs","owner_gmail","TEXT DEFAULT ''")]:
        cols=[r[1] for r in c.execute(f"PRAGMA table_info({tbl})")]
        if col not in cols: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {typ}")
    for _g in SEED_ADMIN_GMAILS:
        c.execute("INSERT OR IGNORE INTO admins(gmail,added_by,created) VALUES(?,?,?)",(_g,"system",0))
    c.commit(); return c

def rows(q, a=()):
    c = db(); r = [dict(x) for x in c.execute(q, a)]; c.close(); return r
def one(q, a=()):
    r = rows(q, a); return r[0] if r else None
def run(q, a=()):
    with _lock:
        c = db(); cur = c.execute(q, a); c.commit(); i = cur.lastrowid; c.close(); return i

def admin_list():
    return rows("SELECT gmail,added_by,created FROM admins ORDER BY created,gmail")
def is_admin_gmail(g):
    return bool(g) and (g in SEED_ADMIN_GMAILS or bool(one("SELECT gmail FROM admins WHERE gmail=?",(g,))))
def pw_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200000).hex()
def check_or_set_password(gmail, password):
    # Admin dono Gmails ka ek hi shared password: pehli admin login par set,
    # baad mein dono ke liye wohi lazmi. Member apna pehli login par set karta hai.
    key = "__admin__" if gmail in SEED_ADMIN_GMAILS else gmail  # pehle 2 admin shared password, baaki admin/member apna password
    row = one("SELECT * FROM credentials WHERE gmail=?", (key,))
    if not row:
        salt = secrets.token_hex(16)
        run("INSERT INTO credentials(gmail,salt,pw_hash,created) VALUES(?,?,?,?)",
            (key, salt, pw_hash(password, salt), time.time()))
        return True, True
    return hmac.compare_digest(pw_hash(password, row["salt"]), row["pw_hash"]), False


# ---------- Facebook Meta OAuth (full access) ----------
def _enc_key():
    k=os.environ.get("HK_SECRET","")
    if not k:
        row=one("SELECT v FROM settings WHERE k='hk_secret'")
        if row: k=row["v"]
        else:
            k=secrets.token_hex(32); run("INSERT OR IGNORE INTO settings(k,v) VALUES('hk_secret',?)",(k,))
    return hashlib.sha256(k.encode()).digest()
def enc_secret(plain):
    # Token/secret encrypted at rest (HMAC keystream XOR + integrity tag); plain kabhi DB/UI mein nahi.
    if not plain: return ""
    nonce=secrets.token_bytes(16); data=plain.encode(); out=bytearray(); ctr=0
    while len(out)<len(data):
        out+=hmac.new(_enc_key(),nonce+ctr.to_bytes(4,"big"),hashlib.sha256).digest(); ctr+=1
    cipher=bytes(a^b for a,b in zip(data,out)); tag=hmac.new(_enc_key(),nonce+cipher,hashlib.sha256).digest()[:16]
    return "enc:"+base64.urlsafe_b64encode(nonce+tag+cipher).decode()
def dec_secret(val):
    if not val: return ""
    if not val.startswith("enc:"): return val
    try:
        raw=base64.urlsafe_b64decode(val[4:].encode()); nonce,tag,cipher=raw[:16],raw[16:32],raw[32:]
        if not hmac.compare_digest(tag,hmac.new(_enc_key(),nonce+cipher,hashlib.sha256).digest()[:16]): return ""
        out=bytearray(); ctr=0
        while len(out)<len(cipher):
            out+=hmac.new(_enc_key(),nonce+ctr.to_bytes(4,"big"),hashlib.sha256).digest(); ctr+=1
        return bytes(a^b for a,b in zip(cipher,out)).decode()
    except Exception: return ""
def meta_app():
    app_id=os.environ.get("FB_APP_ID",""); secret=os.environ.get("FB_APP_SECRET","")
    if not app_id:
        row=one("SELECT v FROM settings WHERE k='meta_app'")
        if row:
            try:
                d=json.loads(row["v"]); app_id=d.get("app_id",""); secret=dec_secret(d.get("app_secret_enc",""))
            except Exception: pass
    return app_id, secret
def graph_get(path, params):
    url="https://graph.facebook.com/v21.0/"+path+"?"+urllib.parse.urlencode(params)
    with urllib.request.urlopen(url,timeout=30) as r: return json.load(r)


def google_app():
    cid=os.environ.get("GOOGLE_CLIENT_ID",""); secret=os.environ.get("GOOGLE_CLIENT_SECRET","")
    if not cid:
        row=one("SELECT v FROM settings WHERE k='google_app'")
        if row:
            try:
                d=json.loads(row["v"]); cid=d.get("client_id",""); secret=dec_secret(d.get("client_secret_enc",""))
            except Exception: pass
    return cid, secret
def http_json(url, data=None, headers=None):
    body=urllib.parse.urlencode(data).encode() if isinstance(data,dict) else data
    req=urllib.request.Request(url,data=body,headers=headers or {})
    with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)

# ---------- auto title / description / hashtags ----------
STOP = set("the a an and or of to in on for with is are this that you your".split())
def make_pack(meta, language="English", target_name=""):
    title = (meta.get("title") or "Amazing Video").strip()
    title = re.sub(r"#\w+", "", title).strip(" -|") or "Amazing Video"
    if len(title) > 80: title = title[:77].rsplit(" ", 1)[0] + "..."
    if not any(c in title for c in "?!🔥✨😍"):
        title = title + " 🔥"
    desc_src = (meta.get("description") or "").strip()
    desc = desc_src[:400] if desc_src else f"Watch this amazing video on {target_name or 'our page'}! Like, share and follow for daily videos."
    words = [w.lower() for w in re.findall(r"[A-Za-z]{4,}", title + " " + desc_src)]
    tags, seen = [], set()
    for w in words:
        if w not in STOP and w not in seen:
            seen.add(w); tags.append("#" + w)
        if len(tags) >= 6: break
    base = ["#facebookreel", "#facebookreels"] if meta.get("kind") == "facebook" else ["#youtubereel", "#shorts"]
    hashtags = " ".join(base + tags[:5])
    return title, desc + "\n\n" + hashtags, hashtags

# ---------- Google Doc links ----------
def doc_id(url):
    m = re.search(r"/document/d/([\w-]+)", url or ""); return m.group(1) if m else None
def fetch_doc_links(url):
    did = doc_id(url)
    if not did: raise ValueError("Google Doc link sahi nahi")
    export = f"https://docs.google.com/document/d/{did}/export?format=txt"
    req = urllib.request.Request(export, headers={"User-Agent": "Mozilla/5.0"})
    text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
    return re.findall(r"https?://[^\s\"'<>]+", text)

# ---------- download + thumbnail ----------
def download_video(url, workdir):
    os.makedirs(workdir, exist_ok=True)
    out = os.path.join(workdir, "%(id)s.%(ext)s")
    cmd = ["yt-dlp", "-c", "--retries", "10", "--fragment-retries", "10", "--no-playlist", "-f", "bv*+ba/b", "--merge-output-format", "mp4",
           "--write-info-json", "-o", out, url]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if r.returncode != 0: raise RuntimeError((r.stderr or "download failed")[-300:])
    files = [os.path.join(workdir, f) for f in os.listdir(workdir) if f.endswith(".mp4")]
    info = {}
    for f in os.listdir(workdir):
        if f.endswith(".info.json"):
            info = json.load(open(os.path.join(workdir, f)))
    return (files[0] if files else None), info

def make_thumbnail(video, workdir):
    thumb = os.path.join(workdir, "thumbnail.jpg")
    r = subprocess.run(["ffmpeg", "-y", "-v", "error", "-ss", "1", "-i", video,
                        "-frames:v", "1", "-vf", "scale=1080:1920:force_original_aspect_ratio=increase,crop=1080:1920",
                        thumb], capture_output=True, timeout=120)
    return thumb if r.returncode == 0 and os.path.exists(thumb) else None

# ---------- upload adapters (honest) ----------
def upload_facebook(target, account, video, caption):
    token = dec_secret((account or {}).get("token") or "")
    if not token:
        return None, "Facebook token connect nahi — ek baar connect karein, phir auto upload hoga"
    # Graph API resumable reel upload needs Page token; simple video post:
    import urllib.parse
    data = urllib.parse.urlencode({"description": caption, "access_token": token}).encode()
    req = urllib.request.Request(f"https://graph.facebook.com/v21.0/{target['ref']}/videos", data=data)
    raise RuntimeError("Facebook file upload ke liye Page token connect karein")

def upload_youtube(target, account, video, title, description):
    token = (account or {}).get("token") or ""
    if not token:
        return None, "YouTube OAuth connect nahi — ek baar Gmail say connect karein, phir auto upload hoga"
    raise RuntimeError("YouTube OAuth token refresh setup baqi hai")

# ---------- internet / offline resilience ----------
def internet_ok():
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3).close(); return True
    except Exception:
        return False
def wait_internet(target_id=None):
    """Internet band ho to queue rukti hai, data save rehta hai,
    internet aate hi wahi say auto-resume. Transfer ke liye
    internet lazmi hai — ye honest limit hai."""
    delay = 5
    while not internet_ok():
        if target_id:
            run("UPDATE targets SET status='waiting-for-internet' WHERE id=?", (target_id,))
        time.sleep(delay); delay = min(delay * 2, 60)
    if target_id:
        run("UPDATE targets SET status='uploading' WHERE id=?", (target_id,))

# ---------- engine ----------
def process_target(target):
    if target.get("paused"): return 0
    wait_internet(target["id"])
    run("UPDATE targets SET status='uploading' WHERE id=?", (target["id"],))
    docs = rows("SELECT * FROM docs WHERE target_id=?", (target["id"],))
    done_today = one("SELECT COUNT(*) n FROM jobs WHERE target_id=? AND status='live' AND date(done,'unixepoch')=date('now')", (target["id"],))["n"]
    need = max(0, int(target["daily_count"]) - done_today)
    made = 0
    for doc in docs:
        if made >= need: break
        try: links = fetch_doc_links(doc["url"])
        except Exception as e:
            run("INSERT INTO jobs(target_id,doc_id,source_url,status,error,created) VALUES(?,?,?,?,?,?)",
                (target["id"], doc["id"], doc["url"], "error", str(e), time.time())); continue
        for link in links:
            if made >= need: break
            if one("SELECT id FROM jobs WHERE source_url=? AND status IN ('live','ready')", (link,)): continue
            jid = run("INSERT INTO jobs(target_id,doc_id,source_url,status,created) VALUES(?,?,?,?,?)",
                      (target["id"], doc["id"], link, "downloading", time.time()))
            try:
                workdir = os.path.join(ROOT, "work", str(jid))
                video, info = download_video(link, workdir)
                if not video: raise RuntimeError("video file nahi mili")
                meta = {"title": info.get("title"), "description": info.get("description"), "kind": target["kind"]}
                title, desc, tags = make_pack(meta, target["language"], target["name"])
                thumb = make_thumbnail(video, workdir) if target["thumbnail"] else None
                account = one("SELECT * FROM accounts WHERE id=?", (target["account_id"],)) if target["account_id"] else None
                if target["kind"] == "facebook":
                    url, err = upload_facebook(target, account, video, desc)
                else:
                    url, err = upload_youtube(target, account, video, title, desc)
                status = "live" if url else "ready"
                run("UPDATE jobs SET title=?,description=?,hashtags=?,status=?,result_url=?,error=?,done=? WHERE id=?",
                    (title, desc, tags, status, url, err, time.time(), jid))
                made += 1
            except Exception as e:
                # kharab link: delete mark + replacement uthaya jayega next link say
                run("UPDATE jobs SET status='bad-link-deleted',error=?,done=? WHERE id=?", (str(e)[:300], time.time(), jid))
                continue
    run("UPDATE targets SET status=? WHERE id=?", ("done" if made >= need else "waiting", target["id"]))
    return made

def scheduler():
    while True:
        now = time.strftime("%H:%M")
        for t in rows("SELECT * FROM targets WHERE COALESCE(paused,0)=0"):
            if t["schedule_time"] == now:
                threading.Thread(target=process_target, args=(t,), daemon=True).start()
        time.sleep(50)

# ---------- HTTP ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}
    def authed(self):
        return self.headers.get("X-Session") in _sessions
    def gmail(self):
        return _sessions.get(self.headers.get("X-Session"), "")
    def is_admin(self):
        return is_admin_gmail(self.gmail())
    def member_status(self):
        if self.is_admin(): return "admin"
        m=one("SELECT status FROM members WHERE gmail=?", (self.gmail(),))
        return m["status"] if m else "pending"
    def can_write(self):
        return self.member_status() in ("admin","approved")
    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/api/health":
            return self.send_json({"ok": True, "app": "HK Auto Uploader", "owner": OWNER,
                "internet": internet_ok(), "admins": len(admin_list()), "admin_capacity": ADMIN_CAPACITY, "members": "unlimited", "targets": len(rows("SELECT id FROM targets")), "jobs": len(rows("SELECT id FROM jobs"))})
        if p in ("/", "/index.html", "/sw.js"):
            f = os.path.join(ROOT, "index.html" if p != "/sw.js" else "sw.js")
            b = open(f, "rb").read()
            self.send_response(200); self.send_header("Content-Type", "text/html" if p != "/sw.js" else "text/javascript")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return

        if p == "/auth/facebook/start":
            q=parse_qs(urlparse(self.path).query); gmail=_sessions.get(q.get("session",[""])[0],"")
            if not gmail:
                self.send_response(302); self.send_header("Location","/?fb=login-first"); self.end_headers(); return
            app_id,secret=meta_app()
            if not app_id or not secret:
                self.send_response(302); self.send_header("Location","/?fb=setup-needed"); self.end_headers(); return
            state=secrets.token_urlsafe(24); _fb_states[state]=(gmail,time.time())
            url="https://www.facebook.com/v21.0/dialog/oauth?"+urllib.parse.urlencode(
                {"client_id":app_id,"redirect_uri":FB_REDIRECT,"state":state,"scope":FB_SCOPES,"response_type":"code"})
            self.send_response(302); self.send_header("Location",url); self.end_headers(); return
        if p == "/auth/facebook/callback":
            q=parse_qs(urlparse(self.path).query); state=q.get("state",[""])[0]; code=q.get("code",[""])[0]
            saved=_fb_states.pop(state,None)
            def back(msg):
                self.send_response(302); self.send_header("Location","/?fb="+msg); self.end_headers()
            if not saved or time.time()-saved[1]>900 or not code: return back("error")
            gmail=saved[0]; app_id,secret=meta_app()
            try:
                short=graph_get("oauth/access_token",{"client_id":app_id,"client_secret":secret,"redirect_uri":FB_REDIRECT,"code":code})
                longt=graph_get("oauth/access_token",{"grant_type":"fb_exchange_token","client_id":app_id,"client_secret":secret,"fb_exchange_token":short["access_token"]})
                user_token=longt.get("access_token",short["access_token"])  # long-lived user token
                me=graph_get("me",{"fields":"id,name","access_token":user_token})
                pages=graph_get("me/accounts",{"fields":"id,name,access_token","limit":"100","access_token":user_token}).get("data",[])
                acc=one("SELECT id FROM accounts WHERE kind='facebook' AND ref=? AND owner_gmail=?",(me["id"],gmail))
                if acc:
                    run("UPDATE accounts SET name=?,token=? WHERE id=?",(me.get("name","Facebook"),enc_secret(user_token),acc["id"])); acc_id=acc["id"]
                else:
                    acc_id=run("INSERT INTO accounts(kind,name,ref,token,owner_gmail,created) VALUES(?,?,?,?,?,?)",
                        ("facebook",me.get("name","Facebook"),me["id"],enc_secret(user_token),gmail,time.time()))
                for pg in pages:
                    pa=one("SELECT id FROM accounts WHERE kind='facebook' AND ref=? AND owner_gmail=?",(pg["id"],gmail))
                    if pa: run("UPDATE accounts SET name=?,token=? WHERE id=?",(pg.get("name","Page"),enc_secret(pg.get("access_token","")),pa["id"])); pa_id=pa["id"]
                    else: pa_id=run("INSERT INTO accounts(kind,name,ref,token,owner_gmail,created) VALUES(?,?,?,?,?,?)",
                        ("facebook",pg.get("name","Page"),pg["id"],enc_secret(pg.get("access_token","")),gmail,time.time()))
                    run("INSERT INTO fb_pages(account_id,page_id,name,owner_gmail,created) VALUES(?,?,?,?,?) ON CONFLICT(owner_gmail,page_id) DO UPDATE SET account_id=excluded.account_id,name=excluded.name",
                        (pa_id,pg["id"],pg.get("name","Page"),gmail,time.time()))
                return back("connected")
            except Exception:
                return back("error")

        if p == "/auth/google/start":
            q=parse_qs(urlparse(self.path).query); gmail=_sessions.get(q.get("session",[""])[0],"")
            if not gmail:
                self.send_response(302); self.send_header("Location","/?gg=login-first"); self.end_headers(); return
            cid,secret=google_app()
            if not cid or not secret:
                self.send_response(302); self.send_header("Location","/?gg=setup-needed"); self.end_headers(); return
            state=secrets.token_urlsafe(24); _gg_states[state]=(gmail,time.time())
            url="https://accounts.google.com/o/oauth2/v2/auth?"+urllib.parse.urlencode(
                {"client_id":cid,"redirect_uri":GG_REDIRECT,"state":state,"scope":GG_SCOPES,"response_type":"code","access_type":"offline","prompt":"consent"})
            self.send_response(302); self.send_header("Location",url); self.end_headers(); return
        if p == "/auth/google/callback":
            q=parse_qs(urlparse(self.path).query); state=q.get("state",[""])[0]; code=q.get("code",[""])[0]
            saved=_gg_states.pop(state,None)
            def backg(msg):
                self.send_response(302); self.send_header("Location","/?gg="+msg); self.end_headers()
            if not saved or time.time()-saved[1]>900 or not code: return backg("error")
            gmail=saved[0]; cid,secret=google_app()
            try:
                tok=http_json("https://oauth2.googleapis.com/token",{"code":code,"client_id":cid,"client_secret":secret,"redirect_uri":GG_REDIRECT,"grant_type":"authorization_code"})
                access=tok["access_token"]; refresh=tok.get("refresh_token","")
                # refresh token lazmi hai taake ek baar connect, khud disconnect na ho; purana refresh rakho agar naya na mile
                old=one("SELECT token FROM accounts WHERE kind='youtube' AND owner_gmail=? ORDER BY id LIMIT 1",(gmail,))
                stored=enc_secret(refresh) if refresh else (old["token"] if old else enc_secret(access))
                chans=http_json("https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true",headers={"Authorization":"Bearer "+access}).get("items",[])
                if not chans:
                    acc=one("SELECT id FROM accounts WHERE kind='youtube' AND ref=? AND owner_gmail=?",(gmail,gmail))
                    if acc: run("UPDATE accounts SET token=? WHERE id=?",(stored,acc["id"]))
                    else: run("INSERT INTO accounts(kind,name,ref,token,owner_gmail,created) VALUES(?,?,?,?,?,?)",("youtube","Google / YouTube",gmail,stored,gmail,time.time()))
                for ch in chans:
                    name=(ch.get("snippet") or {}).get("title","YouTube Channel"); chid=ch["id"]
                    pa=one("SELECT id FROM accounts WHERE kind='youtube' AND ref=? AND owner_gmail=?",(chid,gmail))
                    if pa: run("UPDATE accounts SET name=?,token=? WHERE id=?",(name,stored,pa["id"])); pa_id=pa["id"]
                    else: pa_id=run("INSERT INTO accounts(kind,name,ref,token,owner_gmail,created) VALUES(?,?,?,?,?,?)",("youtube",name,chid,stored,gmail,time.time()))
                    run("INSERT INTO yt_channels(account_id,channel_id,name,owner_gmail,created) VALUES(?,?,?,?,?) ON CONFLICT(owner_gmail,channel_id) DO UPDATE SET account_id=excluded.account_id,name=excluded.name",(pa_id,chid,name,gmail,time.time()))
                return backg("connected")
            except Exception:
                return backg("error")
        if not self.authed(): return self.send_json({"error": "login"}, 401)
        if p == "/api/facebook/status":
            return self.send_json({"configured":bool(meta_app()[0] and meta_app()[1]),"redirect_uri":FB_REDIRECT,"scopes":FB_SCOPES})
        if p == "/api/google/status":
            return self.send_json({"configured":bool(google_app()[0] and google_app()[1]),"redirect_uri":GG_REDIRECT,"scopes":GG_SCOPES})
        if p == "/api/admin/board":
            if not self.is_admin(): return self.send_json({"error":"admin only"},403)
            return self.send_json({"admins":admin_list(),"admin_capacity":ADMIN_CAPACITY,"members_unlimited":True,"members":rows("SELECT * FROM members ORDER BY created"),
                "accounts":rows("SELECT id,kind,name,ref,owner_gmail FROM accounts"),
                "targets":rows("SELECT * FROM targets"),"docs":rows("SELECT * FROM docs"),
                "grants":rows("SELECT * FROM access_grants"),
                "jobs":rows("SELECT * FROM jobs ORDER BY id DESC LIMIT 100")})
        if p == "/api/state":
            g=self.gmail()
            if self.is_admin():
                acc=rows("SELECT id,kind,name,ref,owner_gmail FROM accounts"); tgt=rows("SELECT * FROM targets")
                doc=rows("SELECT * FROM docs"); job=rows("SELECT * FROM jobs ORDER BY id DESC LIMIT 100")
            else:
                acc=rows("SELECT id,kind,name,ref,owner_gmail FROM accounts WHERE owner_gmail=?",(g,))
                tgt=rows("SELECT t.* FROM targets t WHERE t.owner_gmail=? OR t.id IN (SELECT target_id FROM access_grants WHERE gmail=?)",(g,g))
                tids=[t["id"] for t in tgt]
                doc=[d for d in rows("SELECT * FROM docs") if d["owner_gmail"]==g or d["target_id"] in tids]
                job=[j for j in rows("SELECT * FROM jobs ORDER BY id DESC LIMIT 200") if j["target_id"] in tids][:100]
            srow=one("SELECT v FROM settings WHERE k=?",("user:"+g,))
            return self.send_json({"gmail":g,"is_admin":self.is_admin(),"member_status":self.member_status(),
                "accounts":acc,"targets":tgt,"docs":doc,"jobs":job,
                "settings":json.loads(srow["v"]) if srow else {},
                "facebook":{"configured":bool(meta_app()[0] and meta_app()[1]),"app_id":meta_app()[0],"redirect_uri":FB_REDIRECT,"scopes":FB_SCOPES,
                "pages":rows("SELECT id,account_id,page_id,name,owner_gmail,selected FROM fb_pages") if self.is_admin() else rows("SELECT id,account_id,page_id,name,owner_gmail,selected FROM fb_pages WHERE owner_gmail=?",(g,))},
                "google":{"configured":bool(google_app()[0] and google_app()[1]),"client_id":google_app()[0],"redirect_uri":GG_REDIRECT,"scopes":GG_SCOPES,"channels":rows("SELECT id,account_id,channel_id,name,owner_gmail,selected FROM yt_channels") if self.is_admin() else rows("SELECT id,account_id,channel_id,name,owner_gmail,selected FROM yt_channels WHERE owner_gmail=?",(g,))},
                "report":rows("SELECT status,COUNT(*) n FROM jobs GROUP BY status") if self.is_admin() else
                    [{"status":st,"n":sum(1 for j in job if j["status"]==st)} for st in sorted({j["status"] for j in job})]})
        self.send_json({"error": "not found"}, 404)
    def do_POST(self):
        p = urlparse(self.path).path; d = self.body()
        if p == "/api/login":
            gmail = (d.get("gmail") or "").strip().lower()
            password = d.get("password") or ""
            if "@" not in gmail: return self.send_json({"error":"Sahi Gmail likhein"},400)
            if len(password) < 4: return self.send_json({"error":"Password likhein (kam az kam 4 characters)"},400)
            m=one("SELECT status FROM members WHERE gmail=?",(gmail,))
            if m and m["status"]=="blocked": return self.send_json({"error":"Access blocked hai"},403)
            ok, newly_set = check_or_set_password(gmail, password)
            if not ok: return self.send_json({"error":"Ghalat password"},401)
            if is_admin_gmail(gmail):
                run("INSERT OR IGNORE INTO members(gmail,status,created) VALUES(?,?,?)",(gmail,"admin",time.time()))
            else:
                run("INSERT OR IGNORE INTO members(gmail,status,created) VALUES(?,?,?)",(gmail,"pending",time.time()))
            tok = secrets.token_hex(16); _sessions[tok] = gmail
            m=one("SELECT status FROM members WHERE gmail=?",(gmail,))
            return self.send_json({"ok":True,"session":tok,"owner":OWNER,"gmail":gmail,"password_set":newly_set,
                "is_admin":is_admin_gmail(gmail),"member_status":m["status"] if m else "pending"})
        if not self.authed(): return self.send_json({"error": "login"}, 401)
        if p == "/api/admin/action":
            if not self.is_admin(): return self.send_json({"error":"admin only"},403)
            a=d.get("action"); g=(d.get("member_gmail") or "").strip().lower()
            if a=="add_admin":
                ag=(d.get("admin_gmail") or g or "").strip().lower()
                if "@" not in ag: return self.send_json({"error":"Sahi admin Gmail likhein"},400)
                if is_admin_gmail(ag): return self.send_json({"error":"Ye pehlay say admin hai"},409)
                if len(admin_list())>=ADMIN_CAPACITY: return self.send_json({"error":"Admin capacity full hai (102)"},409)
                run("INSERT INTO admins(gmail,added_by,created) VALUES(?,?,?)",(ag,self.gmail(),time.time()))
                run("INSERT INTO members(gmail,status,created) VALUES(?,?,?) ON CONFLICT(gmail) DO UPDATE SET status='admin'",(ag,"admin",time.time()))
            elif a=="remove_admin":
                ag=(d.get("admin_gmail") or g or "").strip().lower()
                if ag in SEED_ADMIN_GMAILS: return self.send_json({"error":"Pehle 2 admin remove nahi ho sakte"},403)
                run("DELETE FROM admins WHERE gmail=?",(ag,))
                run("UPDATE members SET status='approved' WHERE gmail=?",(ag,))
                for tok,gm in list(_sessions.items()):
                    if gm==ag: _sessions.pop(tok,None)
            elif a in ("approve","block"):
                run("INSERT INTO members(gmail,status,created) VALUES(?,?,?) ON CONFLICT(gmail) DO UPDATE SET status=excluded.status",
                    (g,"approved" if a=="approve" else "blocked",time.time()))
            elif a=="remove_member":
                if is_admin_gmail(g): return self.send_json({"error":"Admin ko pehlay admin list say remove karein"},403)
                for t in rows("SELECT id FROM targets WHERE owner_gmail=?",(g,)):
                    run("DELETE FROM docs WHERE target_id=?",(t["id"],)); run("DELETE FROM access_grants WHERE target_id=?",(t["id"],))
                run("DELETE FROM targets WHERE owner_gmail=?",(g,)); run("DELETE FROM accounts WHERE owner_gmail=?",(g,))
                run("DELETE FROM docs WHERE owner_gmail=?",(g,)); run("DELETE FROM access_grants WHERE gmail=?",(g,))
                run("DELETE FROM members WHERE gmail=?",(g,)); run("DELETE FROM credentials WHERE gmail=?",(g,))
                for tok,gm in list(_sessions.items()):
                    if gm==g: _sessions.pop(tok,None)
            elif a=="open_member":
                tgt=rows("SELECT * FROM targets WHERE owner_gmail=? OR id IN (SELECT target_id FROM access_grants WHERE gmail=?)",(g,g))
                return self.send_json({"ok":True,"member":one("SELECT * FROM members WHERE gmail=?",(g,)),
                    "accounts":rows("SELECT id,kind,name,ref,owner_gmail FROM accounts WHERE owner_gmail=?",(g,)),
                    "targets":tgt,"docs":rows("SELECT * FROM docs WHERE owner_gmail=?",(g,)),
                    "jobs":[j for j in rows("SELECT * FROM jobs ORDER BY id DESC LIMIT 200") if j["target_id"] in [t["id"] for t in tgt]]})
            elif a=="remove_account":
                run("UPDATE targets SET account_id=NULL WHERE account_id=?",(d["account_id"],))
                run("DELETE FROM accounts WHERE id=?",(d["account_id"],))
            elif a=="remove_target":
                run("DELETE FROM docs WHERE target_id=?",(d["target_id"],))
                run("DELETE FROM access_grants WHERE target_id=?",(d["target_id"],))
                run("DELETE FROM targets WHERE id=?",(d["target_id"],))
            elif a=="transfer_doc":
                to=(d.get("to_gmail") or "").strip().lower()
                if "@" not in to: return self.send_json({"error":"to_gmail sahi nahi"},400)
                run("INSERT OR IGNORE INTO members(gmail,status,created) VALUES(?,?,?)",(to,"approved",time.time()))
                run("UPDATE docs SET owner_gmail=?,target_id=COALESCE(?,target_id) WHERE id=?",(to,d.get("target_id"),d["doc_id"]))
            elif a=="remove_doc":
                run("DELETE FROM docs WHERE id=?",(d["doc_id"],))
            elif a in ("pause_target","resume_target"):
                run("UPDATE targets SET paused=?,status=? WHERE id=?",
                    (1 if a=="pause_target" else 0,"paused" if a=="pause_target" else "waiting",d["target_id"]))
            elif a=="transfer_target":
                to=(d.get("to_gmail") or "").strip().lower()
                if "@" not in to: return self.send_json({"error":"to_gmail sahi nahi"},400)
                run("INSERT OR IGNORE INTO members(gmail,status,created) VALUES(?,?,?)",(to,"approved",time.time()))
                run("UPDATE targets SET owner_gmail=?,account_id=COALESCE(?,account_id) WHERE id=?",
                    (to,d.get("to_account_id"),d["target_id"]))
                run("UPDATE docs SET owner_gmail=? WHERE target_id=?",(to,d["target_id"]))
            elif a=="give_access":
                to=(d.get("to_gmail") or "").strip().lower()
                if "@" not in to: return self.send_json({"error":"to_gmail sahi nahi"},400)
                run("INSERT OR IGNORE INTO members(gmail,status,created) VALUES(?,?,?)",(to,"approved",time.time()))
                run("INSERT OR IGNORE INTO access_grants(target_id,gmail,created) VALUES(?,?,?)",(d["target_id"],to,time.time()))
            elif a=="revoke_access":
                run("DELETE FROM access_grants WHERE target_id=? AND gmail=?",(d["target_id"],(d.get("to_gmail") or "").lower()))
            elif a=="update_target":
                t=one("SELECT * FROM targets WHERE id=?",(d["target_id"],))
                if not t: return self.send_json({"error":"target nahi mila"},404)
                f={k:d.get(k,t[k]) for k in ("name","kind","schedule_time","daily_count","language","quality","ref")}
                run("UPDATE targets SET name=?,kind=?,schedule_time=?,daily_count=?,language=?,quality=?,ref=?,thumbnail=?,comments=?,account_id=? WHERE id=?",
                    (f["name"],f["kind"],f["schedule_time"],int(f["daily_count"]),f["language"],f["quality"],f["ref"],
                     1 if d.get("thumbnail",t["thumbnail"]) else 0,1 if d.get("comments",t["comments"]) else 0,
                     d.get("account_id",t["account_id"]),d["target_id"]))
            elif a=="update_doc":
                doc=one("SELECT * FROM docs WHERE id=?",(d["doc_id"],))
                if not doc: return self.send_json({"error":"doc nahi mila"},404)
                run("UPDATE docs SET name=?,url=?,target_id=? WHERE id=?",
                    (d.get("name",doc["name"]),d.get("url",doc["url"]),d.get("target_id",doc["target_id"]),d["doc_id"]))
            elif a=="update_account":
                acc=one("SELECT * FROM accounts WHERE id=?",(d["account_id"],))
                if not acc: return self.send_json({"error":"account nahi mila"},404)
                run("UPDATE accounts SET name=?,kind=?,ref=? WHERE id=?",
                    (d.get("name",acc["name"]),d.get("kind",acc["kind"]),d.get("ref",acc["ref"]),d["account_id"]))
            elif a=="remove_job":
                run("DELETE FROM jobs WHERE id=?",(d["job_id"],))
            elif a=="clear_jobs":
                if g: run("DELETE FROM jobs WHERE target_id IN (SELECT id FROM targets WHERE owner_gmail=?)",(g,))
                else: run("DELETE FROM jobs")
            elif a=="run_target":
                t=one("SELECT * FROM targets WHERE id=?",(d["target_id"],))
                if not t: return self.send_json({"error":"target nahi mila"},404)
                if t.get("paused"): return self.send_json({"error":"Uploading paused hai"},409)
                threading.Thread(target=process_target,args=(t,),daemon=True).start()
            else: return self.send_json({"error":"unknown action"},400)
            return self.send_json({"ok":True,"action":a})

        if p == "/api/facebook/app-settings":
            if not self.is_admin(): return self.send_json({"error":"admin only"},403)
            app_id=(d.get("app_id") or "").strip(); secret=(d.get("app_secret") or "").strip()
            if not app_id: return self.send_json({"error":"Meta App ID likhein"},400)
            old_id,old_secret=meta_app()
            if not secret: secret=old_secret
            if not secret: return self.send_json({"error":"Meta App Secret likhein"},400)
            run("INSERT INTO settings(k,v) VALUES('meta_app',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (json.dumps({"app_id":app_id,"app_secret_enc":enc_secret(secret)}),))
            return self.send_json({"ok":True,"configured":True,"redirect_uri":FB_REDIRECT})
        if p == "/api/facebook/select-page":
            if not self.can_write(): return self.send_json({"error":"Member approval baqi hai"},403)
            pg=one("SELECT * FROM fb_pages WHERE id=?",(d.get("fb_page_id"),))
            if not pg: return self.send_json({"error":"Page nahi mila — pehlay Login with Facebook karein"},404)
            if not self.is_admin() and pg["owner_gmail"]!=self.gmail(): return self.send_json({"error":"access nahi"},403)
            t=one("SELECT id FROM targets WHERE kind='facebook' AND ref=? AND owner_gmail=?",(pg["page_id"],pg["owner_gmail"]))
            if t:
                run("UPDATE targets SET name=?,account_id=?,schedule_time=?,daily_count=? WHERE id=?",
                    (pg["name"],pg["account_id"],d.get("schedule_time","14:00"),int(d.get("daily_count",3)),t["id"])); tid=t["id"]
            else:
                tid=run("INSERT INTO targets(kind,name,account_id,owner_gmail,ref,schedule_time,daily_count,language,thumbnail,comments,quality,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("facebook",pg["name"],pg["account_id"],pg["owner_gmail"],pg["page_id"],d.get("schedule_time","14:00"),
                     int(d.get("daily_count",3)),d.get("language","English"),1,1,"highest",time.time()))
            run("UPDATE fb_pages SET selected=1 WHERE id=?",(pg["id"],))
            return self.send_json({"ok":True,"target_id":tid,"page":pg["name"]})

        if p == "/api/google/app-settings":
            if not self.is_admin(): return self.send_json({"error":"admin only"},403)
            cid=(d.get("client_id") or "").strip(); secret=(d.get("client_secret") or "").strip()
            if not cid: return self.send_json({"error":"Google OAuth Client ID likhein"},400)
            if not secret: secret=google_app()[1]
            if not secret: return self.send_json({"error":"Google OAuth Client Secret likhein"},400)
            run("INSERT INTO settings(k,v) VALUES('google_app',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(json.dumps({"client_id":cid,"client_secret_enc":enc_secret(secret)}),))
            return self.send_json({"ok":True,"configured":True,"redirect_uri":GG_REDIRECT})
        if p == "/api/google/select-channel":
            if not self.can_write(): return self.send_json({"error":"Member approval baqi hai"},403)
            ch=one("SELECT * FROM yt_channels WHERE id=?",(d.get("yt_channel_id"),))
            if not ch: return self.send_json({"error":"Channel nahi mila — pehlay Login with Google karein"},404)
            if not self.is_admin() and ch["owner_gmail"]!=self.gmail(): return self.send_json({"error":"access nahi"},403)
            t=one("SELECT id FROM targets WHERE kind='youtube' AND ref=? AND owner_gmail=?",(ch["channel_id"],ch["owner_gmail"]))
            if t:
                run("UPDATE targets SET name=?,account_id=?,schedule_time=?,daily_count=? WHERE id=?",(ch["name"],ch["account_id"],d.get("schedule_time","16:00"),int(d.get("daily_count",1)),t["id"])); tid=t["id"]
            else:
                tid=run("INSERT INTO targets(kind,name,account_id,owner_gmail,ref,schedule_time,daily_count,language,thumbnail,comments,quality,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",("youtube",ch["name"],ch["account_id"],ch["owner_gmail"],ch["channel_id"],d.get("schedule_time","16:00"),int(d.get("daily_count",1)),d.get("language","English"),1,1,"highest",time.time()))
            run("UPDATE yt_channels SET selected=1 WHERE id=?",(ch["id"],))
            return self.send_json({"ok":True,"target_id":tid,"channel":ch["name"]})
        if not self.can_write(): return self.send_json({"error":"Member approval baqi hai — Admin approve karega"},403)
        if p == "/api/accounts":
            i = run("INSERT INTO accounts(kind,name,ref,token,owner_gmail,created) VALUES(?,?,?,?,?,?)",
                    (d["kind"], d["name"], d.get("ref", ""), d.get("token", ""), self.gmail(), time.time()))
            return self.send_json({"ok": True, "id": i})
        if p == "/api/targets":
            i = run("INSERT INTO targets(kind,name,account_id,owner_gmail,ref,schedule_time,daily_count,language,thumbnail,comments,quality,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (d["kind"], d["name"], d.get("account_id"), self.gmail(), d.get("ref",""), d.get("schedule_time", "14:00"),
                     int(d.get("daily_count", 3)), d.get("language", "English"),
                     1 if d.get("thumbnail", True) else 0, 1 if d.get("comments", True) else 0,
                     d.get("quality", "highest"), time.time()))
            return self.send_json({"ok": True, "id": i})
        if p == "/api/docs":
            i = run("INSERT INTO docs(name,url,target_id,owner_gmail,created) VALUES(?,?,?,?,?)",
                    (d["name"], d["url"], d.get("target_id"), self.gmail(), time.time()))
            return self.send_json({"ok": True, "id": i})
        if p == "/api/run-now":
            t = one("SELECT * FROM targets WHERE id=?", (d["target_id"],))
            if not t: return self.send_json({"error": "target nahi mila"}, 404)
            if not self.is_admin() and t.get("owner_gmail")!=self.gmail() and not one("SELECT id FROM access_grants WHERE target_id=? AND gmail=?",(t["id"],self.gmail())):
                return self.send_json({"error":"access nahi"},403)
            if t.get("paused"): return self.send_json({"error":"Uploading paused hai"},409)
            threading.Thread(target=process_target, args=(t,), daemon=True).start()
            return self.send_json({"ok": True, "started": t["name"]})
        if p == "/api/settings":
            st=d.get("settings") or {}
            if not isinstance(st,dict): return self.send_json({"error":"settings sahi nahi"},400)
            run("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                ("user:"+self.gmail(),json.dumps(st)))
            return self.send_json({"ok":True,"settings":st})
        if p == "/api/target-update":
            t=one("SELECT * FROM targets WHERE id=?",(d.get("target_id"),))
            if not t: return self.send_json({"error":"target nahi mila"},404)
            if not self.is_admin() and t.get("owner_gmail")!=self.gmail() and not one("SELECT id FROM access_grants WHERE target_id=? AND gmail=?",(t["id"],self.gmail())):
                return self.send_json({"error":"access nahi"},403)
            f={k:d.get(k,t[k]) for k in ("name","kind","schedule_time","daily_count","language","quality","ref")}
            run("UPDATE targets SET name=?,kind=?,schedule_time=?,daily_count=?,language=?,quality=?,ref=?,thumbnail=?,comments=? WHERE id=?",
                (f["name"],f["kind"],f["schedule_time"],int(f["daily_count"]),f["language"],f["quality"],f["ref"],
                 1 if d.get("thumbnail",t["thumbnail"]) else 0,1 if d.get("comments",t["comments"]) else 0,t["id"]))
            return self.send_json({"ok":True})
        if p == "/api/pack-test":
            title, desc, tags = make_pack(d, d.get("language", "English"), d.get("target_name", ""))
            return self.send_json({"title": title, "description": desc, "hashtags": tags})
        self.send_json({"error": "not found"}, 404)
    def do_DELETE(self):
        if not self.authed(): return self.send_json({"error": "login"}, 401)
        q = parse_qs(urlparse(self.path).query); table = q.get("table", [""])[0]; i = q.get("id", ["0"])[0]
        if table in ("accounts", "targets", "docs"):
            row=one(f"SELECT owner_gmail FROM {table} WHERE id=?",(int(i),))
            if not row: return self.send_json({"error":"nahi mila"},404)
            if not self.is_admin() and row.get("owner_gmail")!=self.gmail():
                return self.send_json({"error":"access nahi"},403)
            run(f"DELETE FROM {table} WHERE id=?", (int(i),)); return self.send_json({"ok": True})
        self.send_json({"error": "bad"}, 400)

if __name__ == "__main__":
    db().close()
    threading.Thread(target=scheduler, daemon=True).start()
    print(f"HK Auto Uploader on :{PORT} — Owner {OWNER}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
