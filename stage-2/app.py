from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sqlite3
import threading
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB = os.environ.get("DB_PATH", "/data/exposure.sqlite3")
LOCK = threading.RLock()
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
ECOS = {"plain", "wren", "heron", "crane"}


_MISSING=object()
def ecosystem(value=_MISSING):
    value = "plain" if value is _MISSING else value
    if value not in ECOS: raise ValueError()
    return value


def pkey(e, p): return e + "/" + p


def order(e, text):
    if not isinstance(text,str) or not text.isascii() or len(text)>64: raise ValueError()
    n=r"(?:0|[1-9][0-9]{0,8})"
    if e=="plain":
        m=re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})",text)
        if not m: raise ValueError()
        return tuple(map(int,m.groups()))
    if e=="wren":
        m=re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",text)
        if not m: raise ValueError()
        core=tuple(map(int,m.groups()[:3])); pre=m.group(4)
        if not pre:return core,1,()
        ids=[]
        for i in pre.split("."):
            if i.isdigit():
                if not re.fullmatch(n,i):raise ValueError()
                ids.append((1,int(i)))
            else:ids.append((0,i))
        return core,0,tuple(ids)
    if e=="heron":
        m=re.fullmatch(r"(?:(0|[1-9][0-9]{0,8})!)?((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(a|b|rc)(0|[1-9][0-9]{0,8})|\.(post|dev)(0|[1-9][0-9]{0,8}))?",text)
        if not m:raise ValueError()
        ep,rel,pre,pn,post,postn=m.groups(); nums=[int(x) for x in rel.split(".")]
        while nums and nums[-1]==0:nums.pop()
        kind=pre or post; rank={"dev":0,"a":1,"b":2,"rc":3,None:4,"post":5}[kind]
        return int(ep or 0),tuple(nums),rank,int(pn or postn or 0)
    if e=="crane":
        m=re.fullmatch(r"(?:(0|[1-9][0-9]{0,8}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?",text)
        if not m or re.search(r"[0-9]{10}",text):raise ValueError()
        ep,up,rev=m.groups()
        def part(v):
            runs=[]
            for letters,digits in re.findall(r"([^0-9]*)([0-9]*)",v):
                if letters or digits:
                    weight=lambda c:{"~":-1,".":300,"+":301}.get(c,ord(c))
                    runs.append((tuple([weight(x) for x in letters]+[0]),int(digits or 0)))
            return tuple(runs)+(((0,),0),)
        return int(ep or 0),part(up),part(rev or "0")
    raise ValueError()


def same(e,a,b): return order(e,a)==order(e,b)


def fresh():
    return {"teams": {}, "deployments": {}, "tokens": {}, "used_tokens": [], "releases": {},
            "advisories": {}, "scans": {}, "changes": {}, "plans": {}, "open": {},
            "history": {}, "idempotency": {}, "day": 0, "seq": 0, "initial": None,
            "yanks": {}, "freezes": []}


def import_stage1(old):
    if not isinstance(old,dict):raise ValueError()
    s=copy.deepcopy(old)
    expected={"teams","deployments","tokens","used_tokens","releases","advisories","scans","changes","plans","open","history","idempotency","day","seq","initial"}
    if set(s)!=expected:raise ValueError()
    s["releases"]={pkey("plain",p):vs for p,vs in s.get("releases",{}).items()}
    for d in s.get("deployments",{}).values():
        d["initial_criticality"]=d["criticality"];d["initial_windows"]=d["windows"]
    for a in s.get("advisories",{}).values():a["ecosystem"]="plain"
    for rows in s.get("scans",{}).values():
        for scan in rows:
            for p in scan["packages"]:p["ecosystem"]="plain"
    for did, rows in s.get("scans",{}).items():
        for scan in rows:
            scan["packages"].sort(key=lambda x:(x["ecosystem"],x["package"]))
    s["yanks"]={};s["freezes"]=[]
    return s


def db():
    os.makedirs(os.path.dirname(DB) or ".", exist_ok=True)
    con = sqlite3.connect(DB, timeout=30, isolation_level=None)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
    con.execute("INSERT OR IGNORE INTO state VALUES (1, ?)", (json.dumps(fresh()),))
    return con


def load(con):
    return json.loads(con.execute("SELECT body FROM state WHERE id=1").fetchone()[0])


def save(con, s):
    con.execute("UPDATE state SET body=? WHERE id=1", (json.dumps(s, separators=(",", ":")),))


def ver(x):
    if not isinstance(x, str) or not VERSION.fullmatch(x): raise ValueError()
    return tuple(map(int, x.split(".")))


def pkg(x):
    if not isinstance(x, str) or not NAME.fullmatch(x): raise ValueError()
    return x


def ident(x):
    if not isinstance(x, str) or not IDENT.fullmatch(x): raise ValueError()
    return x


def integer(x, lo, hi=None):
    if type(x) is not int or x < lo or (hi is not None and x > hi): raise ValueError()
    return x


def obj(x, fields, required=None):
    if not isinstance(x, dict) or set(x)-set(fields) or (required or fields) - set(x): raise ValueError()
    return x


def ranges_ok(rs):
    if not isinstance(rs, list) or not 1 <= len(rs) <= 10: raise ValueError()
    out=[]
    for r in rs:
        obj(r, {"introduced", "fixed"})
        a,b=r["introduced"],r["fixed"]
        # Bounds are validated by the advisory's ecosystem in mutate().
        out.append({"introduced":a,"fixed":b})
    return out


def in_ranges_e(e,v,rs):
    at=order(e,v)
    return any((r["introduced"] is None or at>=order(e,r["introduced"])) and
               (r["fixed"] is None or at<order(e,r["fixed"])) for r in rs)


def response(status, data=None): return status, data


class Reject(Exception):
    def __init__(self,status,code): self.status,self.code=status,code


def err(status,code): raise Reject(status,code)


def exposures(s, only=None):
    out=[]
    for did,d in s["deployments"].items():
        if only is not None and did!=only: continue
        for aid,e in s["open"].get(did,{}).items():
            a=s["advisories"][aid]
            due=e["opened_day"]+ (7 if a["severity"]>=90 else 30 if a["severity"]>=70 else 90 if a["severity"]>=40 else 180)
            out.append({"deployment_id":did,"advisory_id":aid,"ecosystem":a.get("ecosystem","plain"),"package":a["package"],"version":e["version"],
                        "opened_day":e["opened_day"],"fix_by":due,"exploited":a["exploited_day"] is not None,
                        "overdue":s["day"]>due})
    return sorted(out,key=lambda x:(x["deployment_id"],x["advisory_id"]))


def sync_one(s,did,day):
    d=s["deployments"][did]
    scan=s["scans"].get(did)
    if not scan: return
    current={pkey(x.get("ecosystem","plain"),x["package"]):x["version"] for x in scan[-1]["packages"]}
    new={}
    for aid,a in s["advisories"].items():
        p=pkey(a.get("ecosystem","plain"),a["package"])
        if p in current and in_ranges_e(a.get("ecosystem","plain"),current[p],a["ranges"]):
            old=s["open"].get(did,{}).get(aid)
            new[aid]={"version":current[p],"opened_day":old["opened_day"] if old else day}
    s["open"][did]=new


def validate_reset(b):
    obj(b,{"teams","deployments","feed_token","scanner_token","ops_token"})
    if not isinstance(b["teams"],list) or not isinstance(b["deployments"],list): raise ValueError()
    s=fresh(); seen=set()
    def token(t):
        if not isinstance(t,str) or not t or t in seen: raise ValueError()
        seen.add(t); s["used_tokens"].append(t)
    for t in b["teams"]:
        obj(t,{"team_id","token"}); i=ident(t["team_id"]); token(t["token"])
        if i in s["teams"]: raise ValueError()
        s["teams"][i]={"token":t["token"]}; s["tokens"][t["token"]]={"type":"team","id":i}
    for role in ("feed","scanner","ops"):
        k=role+"_token"; token(b[k]); s["tokens"][b[k]]={"type":role}
    for d in b["deployments"]:
        obj(d,{"deployment_id","team_id","criticality","windows"}); i=ident(d["deployment_id"]); t=ident(d["team_id"])
        integer(d["criticality"],1,5)
        w=d["windows"]
        if not isinstance(w,list) or not w or any(type(x)is not int or x<0 or x>6 for x in w) or len(set(w))!=len(w): raise ValueError()
        if i in s["deployments"] or t not in s["teams"]: raise ValueError()
        s["deployments"][i]={"deployment_id":i,"team_id":t,"criticality":d["criticality"],"windows":w,
                            "initial_criticality":d["criticality"],"initial_windows":w}
        s["scans"][i]=[]; s["open"][i]={}; s["history"][i]=[]
    s["initial"]={"teams":copy.deepcopy(b["teams"]),"deployments":copy.deepcopy(b["deployments"]),
                  "feed_token":b["feed_token"],"scanner_token":b["scanner_token"],"ops_token":b["ops_token"]}
    return s


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a): pass
    def send(self,status,data=None):
        raw=b"" if data is None else json.dumps(data,separators=(",",":")).encode()
        self.send_response(status)
        if data is not None: self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw))); self.end_headers()
        if raw: self.wfile.write(raw)
    def dashboard(self):
        page='''<!doctype html><html><head><meta charset="utf-8"><title>Exposure</title></head><body>
<label>Operations token <input data-testid="dashboard-token" type="text"></label>
<button data-testid="dashboard-open">Open</button><button data-testid="dashboard-refresh">Refresh</button>
<div data-testid="dashboard-error" hidden></div><main id="fleet" hidden>
<div id="summary"></div><label>Ecosystem <select data-testid="exposures-ecosystem">
<option value="">All ecosystems</option><option value="plain">plain</option><option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option></select></label>
<div data-testid="exposures"></div></main>
<script>
const token=document.querySelector('[data-testid="dashboard-token"]'), error=document.querySelector('[data-testid="dashboard-error"]');
const fleet=document.querySelector('#fleet'), filter=document.querySelector('[data-testid="exposures-ecosystem"]'); let opened=false;
const fields=['day','open_exposures','overdue','exploited_open','risk'];
async function load(){error.hidden=true; try {
 let h={Authorization:'Bearer '+token.value};
 let [sr,er]=await Promise.all([fetch('/summary',{headers:h}),fetch('/exposures?limit=500'+(filter.value?'&ecosystem='+encodeURIComponent(filter.value):''),{headers:h})]);
 if(!sr.ok||!er.ok) throw new Error('Invalid operations token'); let s=await sr.json(), data=await er.json();
 document.querySelector('#summary').innerHTML=fields.map(k=>'<span data-testid="summary-'+k.replaceAll('_','-')+'">'+s[k]+'</span>').join(' ');
 document.querySelector('[data-testid="exposures"]').innerHTML=data.exposures.slice(0,50).map(e=>{let id='exposure-'+e.deployment_id+'/'+e.advisory_id;let state=e.exploited?'exploited':e.overdue?'overdue':'open';return '<div data-testid="'+id+'"><span data-testid="'+id+'-package">'+e.ecosystem+' '+e.package+'</span><span data-testid="'+id+'-version">'+e.version+'</span><span data-testid="'+id+'-due">'+e.fix_by+'</span><span data-testid="'+id+'-state">'+state+'</span></div>'}).join('');
 fleet.hidden=false;opened=true;
 }catch(e){fleet.hidden=true;opened=false;error.textContent=e.message;error.hidden=false;}}
document.querySelector('[data-testid="dashboard-open"]').onclick=load;document.querySelector('[data-testid="dashboard-refresh"]').onclick=()=>{if(opened)load()};filter.onchange=()=>{if(opened)load()};
</script></body></html>'''
        raw=page.encode();self.send_response(200);self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
    def body(self):
        try:
            n=int(self.headers.get("Content-Length","0")); x=json.loads(self.rfile.read(n))
            if not isinstance(x,dict): raise ValueError()
            return x
        except Exception: err(422,"validation_failed")
    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def route(self,method):
        path=urlparse(self.path).path.rstrip("/") or "/"; q=parse_qs(urlparse(self.path).query,keep_blank_values=True)
        if method=="GET" and path=="/health": return self.send(200,{"status":"ok"})
        if method=="GET" and path=="/dashboard": return self.dashboard()
        with LOCK:
            con=db()
            try:
                s=load(con)
                if method=="POST" and path=="/_test/reset":
                    b=self.body()
                    try: ns=validate_reset(b)
                    except (ValueError,TypeError,KeyError): err(422,"validation_failed")
                    save(con,ns); return self.send(204)
                if method=="GET" and path=="/_test/export": return self.send(200,{"format":"exposure-stage-2","state":s})
                if method=="POST" and path=="/_test/import":
                    b=self.body()
                    if set(b)!={"format","state"} or b.get("format") not in ("exposure-stage-1","exposure-stage-2") or not isinstance(b.get("state"),dict): err(422,"validation_failed")
                    try:
                        ns=b["state"]
                        if b.get("format")=="exposure-stage-1": ns=import_stage1(ns)
                        elif set(ns)!=set(fresh()) or not isinstance(ns["tokens"],dict): raise ValueError()
                        json.dumps(ns)
                    except Exception: err(422,"validation_failed")
                    save(con,ns); return self.send(204)
                self.handle_api(con,s,method,path,q)
            except Reject as e:
                self.send(e.status,{"error":{"code":e.code,"message":e.code}})
            except (ValueError,TypeError,KeyError,IndexError):
                self.send(422,{"error":{"code":"validation_failed","message":"validation_failed"}})
            finally: con.close()

    def handle_api(self,con,s,method,path,q):
        b=None
        # Determine caller first; path ownership is checked only after permission.
        tok=self.headers.get("Authorization","")
        token=tok[7:] if tok.startswith("Bearer ") else ""
        who=s["tokens"].get(token)
        if who is None: err(401,"unauthenticated")
        role=who["type"]
        # route permission before path identifiers
        allowed=(method=="POST" and (path in ("/releases","/advisories","/tokens","/plans","/yanks","/freezes") or
                  re.fullmatch(r"/advisories/[^/]+/exploited",path) or re.fullmatch(r"/deployments/[^/]+/(scans|changes)",path))) or (method=="GET" and path in ("/exposures","/summary")) or (method=="GET" and (re.fullmatch(r"/deployments/[^/]+",path) or re.fullmatch(r"/advisories/[^/]+",path)))
        if not allowed: err(404,"not_found")
        permitted={"feed":path in("/releases","/advisories","/yanks") or bool(re.fullmatch(r"/advisories/[^/]+/exploited",path)),
                   "scanner":bool(re.fullmatch(r"/deployments/[^/]+/scans",path)),
                   "ops":path in("/tokens","/plans","/summary","/freezes") or bool(re.fullmatch(r"/deployments/[^/]+(?:/(?:changes|scans))?",path)) or bool(re.fullmatch(r"/advisories/[^/]+",path)) or path=="/exposures",
                   "team":bool(re.fullmatch(r"/deployments/[^/]+",path)) or path in("/exposures","/freezes")}
        if not permitted.get(role,False): err(403,"forbidden")
        # validate path id and lookup before body
        m=re.fullmatch(r"/deployments/([^/]+)(?:/(scans|changes))?",path)
        if m:
            did=ident(m.group(1)); d=s["deployments"].get(did)
            if d is None or (role=="team" and d["team_id"]!=who["id"]): err(404,"not_found")
        m=re.fullmatch(r"/advisories/([^/]+)(?:/exploited)?",path)
        if m and path!="/advisories":
            aid=ident(m.group(1))
            if method=="GET" and aid not in s["advisories"]: err(404,"not_found")
        if method=="GET": return self.get_api(s,path,q,role,who)
        b=self.body()
        # Exact idempotency/replay after body validation, before stale time.
        mutating=path in("/releases","/advisories","/tokens","/plans","/yanks","/freezes") or bool(re.fullmatch(r"/advisories/[^/]+/exploited",path)) or bool(re.fullmatch(r"/deployments/[^/]+/(scans|changes)",path))
        key=self.headers.get("Idempotency-Key")
        if mutating and (not key or len(key)>200): err(422,"validation_failed")
        caller=role+":"+(who.get("id","") if role=="team" else "")
        dig=hashlib.sha256((method+" "+path+"\n"+json.dumps(b,sort_keys=True,separators=(",",":"))).encode()).hexdigest()
        ik=caller+":"+key if mutating else None
        if ik and ik in s["idempotency"]:
            old=s["idempotency"][ik]
            if old["digest"]!=dig: err(409,"idempotency_key_reuse")
            return self.send(old["status"],old["body"])
        try: status,payload=self.mutate(s,method,path,b,role,who)
        except Reject as e:
            if ik:
                s["idempotency"][ik]={"digest":dig,"status":e.status,"body":{"error":{"code":e.code,"message":e.code}}}; save(con,s)
            raise
        if "day" in b:
            day=integer(b["day"],0)
            if status in (200,201): s["day"]=max(s["day"],day)
        if ik: s["idempotency"][ik]={"digest":dig,"status":status,"body":payload}
        save(con,s); self.send(status,payload)

    def get_api(self,s,path,q,role,who):
        m=re.fullmatch(r"/deployments/([^/]+)",path)
        if m:
            d=s["deployments"][m.group(1)]; return self.send(200,{"deployment":self.deployment(s,d)})
        m=re.fullmatch(r"/advisories/([^/]+)",path)
        if m:return self.send(200,{"advisory":s["advisories"][m.group(1)]})
        if path=="/summary":
            rows=exposures(s); risk=0
            for e in rows:
                a=s["advisories"][e["advisory_id"]]; d=s["deployments"][e["deployment_id"]]
                c=self.criticality(s,d,s["day"]); risk+=c*a["severity"]*(10 if a["exploited_day"] is not None and a["exploited_day"]<=s["day"] else 1)*(5 if s["day"]>e["fix_by"] else 1)
            return self.send(200,{"day":s["day"],"open_exposures":len(rows),"overdue":sum(e["overdue"] for e in rows),"exploited_open":sum(e["exploited"] for e in rows),"risk":risk})
        if path=="/exposures":
            did=q.get("deployment_id",[None])[0]; limit=q.get("limit",["100"])[0]; after=q.get("after",[None])[0]
            if did is not None:
                if not IDENT.fullmatch(did) or did not in s["deployments"] or (role=="team" and s["deployments"][did]["team_id"]!=who["id"]): err(404,"not_found")
            eco=q.get("ecosystem",[None])[0]
            if eco is not None and eco not in ECOS:err(422,"validation_failed")
            if not re.fullmatch(r"[0-9]+",limit) or not 1<=int(limit)<=500: err(422,"validation_failed")
            if after is not None and (after.count("/")!=1 or not all(IDENT.fullmatch(x) for x in after.split("/"))): err(422,"validation_failed")
            rows=exposures(s,did)
            if eco is not None: rows=[x for x in rows if x["ecosystem"]==eco]
            if role=="team": rows=[x for x in rows if s["deployments"][x["deployment_id"]]["team_id"]==who["id"]]
            if after: rows=[x for x in rows if (x["deployment_id"],x["advisory_id"])>tuple(after.split("/"))]
            page=rows[:int(limit)]; return self.send(200,{"exposures":page,"has_more":len(rows)>len(page)})
        err(404,"not_found")

    def deployment(self,s,d):
        scans=s["scans"][d["deployment_id"]]
        settings={k:v for k,v in d.items() if k not in ("initial_criticality","initial_windows")}
        settings["criticality"]=d["initial_criticality"]
        settings["windows"]=d["initial_windows"]
        for day,row in s["changes"].get(d["deployment_id"],[]):
            if day<=s["day"]: settings.update({k:v for k,v in row.items() if k!="day"})
        last=scans[-1] if scans else None
        settings["packages"]=[{"ecosystem":x.get("ecosystem","plain"),"package":x["package"],"version":x["version"]}
                               for x in sorted(last["packages"],key=lambda x:(x.get("ecosystem","plain"),x["package"]))] if last else []
        settings["last_scan_day"]=last["day"] if last else None
        return settings

    def criticality(self,s,d,day):
        c=d["initial_criticality"]
        for at,ch in s["changes"].get(d["deployment_id"],[]):
            if at<=day and "criticality" in ch:c=ch["criticality"]
        return c

    def mutate(self,s,method,path,b,role,who):
        day=integer(b.get("day"),0)
        if day<s["day"]: err(409,"stale_time")
        if path=="/releases":
            obj(b,{"ecosystem","package","version","day"},{"package","version","day"}); e=ecosystem(b["ecosystem"] if "ecosystem" in b else _MISSING); p=pkg(b["package"]); v=b["version"]; order(e,v); pk=pkey(e,p)
            if any(same(e,v,old) for old in s["releases"].get(pk,[])):err(409,"already_released")
            s["releases"].setdefault(pk,[]).append(v); s["releases"][pk].sort(key=lambda x:order(e,x))
            return response(201,{"release":{"ecosystem":e,"package":p,"version":v,"day":day}})
        if path=="/advisories":
            obj(b,{"advisory_id","ecosystem","package","ranges","severity","likelihood","day"},{"advisory_id","package","ranges","severity","likelihood","day"}); e=ecosystem(b["ecosystem"] if "ecosystem" in b else _MISSING); aid=ident(b["advisory_id"]); p=pkg(b["package"])
            rs=ranges_ok(b["ranges"])
            for r in rs:
                if r["introduced"] is not None:order(e,r["introduced"])
                if r["fixed"] is not None:order(e,r["fixed"])
                if r["introduced"] is not None and r["fixed"] is not None and order(e,r["introduced"])>=order(e,r["fixed"]):raise ValueError()
            severity=integer(b["severity"],0,100); likelihood=integer(b["likelihood"],0,1000)
            if aid in s["advisories"]:err(409,"already_exists")
            a={"advisory_id":aid,"ecosystem":e,"package":p,"ranges":rs,"severity":severity,"likelihood":likelihood,"published_day":day,"exploited_day":None}
            s["advisories"][aid]=a
            for did in s["deployments"]:sync_one(s,did,day)
            return response(201,{"advisory":a})
        m=re.fullmatch(r"/advisories/([^/]+)/exploited",path)
        if m:
            obj(b,{"day"}); aid=m.group(1); a=s["advisories"].get(aid)
            if not a:err(404,"not_found")
            if a["exploited_day"] is not None:err(409,"already_exploited")
            a["exploited_day"]=day; return response(200,{"advisory":a})
        m=re.fullmatch(r"/deployments/([^/]+)/(scans|changes)",path)
        if m:
            did,action=m.groups(); d=s["deployments"][did]
            if action=="scans":
                obj(b,{"day","packages"})
                if not isinstance(b["packages"],list):raise ValueError()
                seen=set(); ps=[]
                for row in b["packages"]:
                    obj(row,{"ecosystem","package","version"},{"package","version"}); e=ecosystem(row["ecosystem"] if "ecosystem" in row else _MISSING); p=pkg(row["package"]); v=row["version"]; order(e,v); pk=pkey(e,p)
                    if pk in seen:raise ValueError()
                    seen.add(pk)
                    if not any(same(e,v,rv) for rv in s["releases"].get(pk,[])):err(409,"unknown_release")
                    ps.append({"ecosystem":e,"package":p,"version":v})
                s["scans"].setdefault(did,[]).append({"day":day,"seq":s["seq"],"packages":sorted(ps,key=lambda x:(x["ecosystem"],x["package"]))})
                s["seq"]+=1;sync_one(s,did,day)
                return response(200,{"deployment":self.deployment(s,d)})
            obj(b,{"day","criticality","windows"},{"day"})
            if "criticality" not in b and "windows" not in b:raise ValueError()
            ch={"day":day}
            if "criticality" in b:ch["criticality"]=integer(b["criticality"],1,5)
            if "windows" in b:
                w=b["windows"]
                if not isinstance(w,list) or not w or len(w)!=len(set(w)) or any(type(x)is not int or x<0 or x>6 for x in w):raise ValueError()
                ch["windows"]=w
            s["changes"].setdefault(did,[]).append((day,ch)); s["day"]=max(s["day"],day);return response(200,{"deployment":self.deployment(s,d)})
        if path=="/tokens":
            if set(b)-{"role","feed","scanner","team_id","token","day"} or "token" not in b:raise ValueError()
            choices=[x for x in ("role","feed","scanner","team_id") if x in b]
            if len(choices)!=1:raise ValueError()
            choice=choices[0]; new=b["token"]
            if not isinstance(new,str) or not new:raise ValueError()
            if choice=="team_id":
                tid=ident(b["team_id"])
                if tid not in s["teams"]:err(404,"not_found")
                caller=f"team:{tid}"
            else:
                role_name=b[choice] if choice=="role" else choice
                if role_name not in ("feed","scanner"):raise ValueError()
                caller=role_name
            if new in s["used_tokens"]:err(409,"token_taken")
            old=next((t for t,x in s["tokens"].items() if ((x["type"]+":"+x.get("id", ""))==caller)),None)
            if old:s["tokens"].pop(old)
            s["tokens"][new]={"type":caller.split(":")[0],**({"id":caller.split(":")[1]} if ":" in caller else {})};s["used_tokens"].append(new)
            return response(200,{"token":{"team_id":b.get("team_id"),"day":day}})
        if path=="/yanks":
            obj(b,{"ecosystem","package","version","day"},{"package","version","day"});e=ecosystem(b["ecosystem"] if "ecosystem" in b else _MISSING);p=pkg(b["package"]);v=b["version"];order(e,v);pk=pkey(e,p)
            release=next((x for x in s["releases"].get(pk,[]) if same(e,x,v)),None)
            if release is None:err(409,"unknown_release")
            yk=pk+"@"+str(order(e,release))
            if yk in s["yanks"]:err(409,"already_yanked")
            s["yanks"][yk]={"ecosystem":e,"package":p,"version":release,"day":day}
            return response(200,{"yank":s["yanks"][yk]})
        if path=="/freezes":
            obj(b,{"deployment_id","from","until","day"});did=ident(b["deployment_id"]);d=s["deployments"].get(did)
            if d is None or (role=="team" and d["team_id"]!=who["id"]):err(404,"not_found")
            start=integer(b["from"],day);until=integer(b["until"],start)
            fr={"deployment_id":did,"from":start,"until":until,"day":day};s["freezes"].append(fr)
            return response(201,{"freeze":fr})
        if path=="/plans":
            obj(b,{"day","slots"}); slots=integer(b["slots"],0,1000)
            if str(day) in s["plans"]:err(409,"already_planned")
            candidates=[]
            for e in exposures(s):
                d=s["deployments"][e["deployment_id"]]; a=s["advisories"][e["advisory_id"]]; p=a["package"];eco=a.get("ecosystem","plain");pk=pkey(eco,p)
                windows=d["initial_windows"]
                for at,ch in s["changes"].get(d["deployment_id"],[]):
                    if at<=day and "windows" in ch: windows=ch["windows"]
                if day%7 not in windows:continue
                if any(f["deployment_id"]==d["deployment_id"] and f["from"]<=day<=f["until"] for f in s.get("freezes",[])):continue
                current=e["version"]
                yanked={str(order(eco,y["version"])) for y in s.get("yanks",{}).values() if pkey(y["ecosystem"],y["package"])==pk}
                closing=[v for v in s["releases"].get(pk,[]) if order(eco,v)>order(eco,current) and str(order(eco,v)) not in yanked and not in_ranges_e(eco,v,a["ranges"])]
                if closing:
                    c=self.criticality(s,d,day); wt=c*a["severity"]*(10 if a["exploited_day"] is not None and a["exploited_day"]<=day else 1)*(5 if day>e["fix_by"] else 1)
                    candidates.append((-wt,e["deployment_id"],e["advisory_id"],eco,p,closing))
            upgrades=[]; done=set(); slotgroups=set()
            for _,did,aid,eco,p,versions in sorted(candidates):
                if (did,eco,p) in done:continue
                v=next((v for v in versions if eco!="plain" and (eco,p,order(eco,v)) in slotgroups),None)
                if v is None:
                    v=versions[0]
                    group=(eco,p,order(eco,v)) if eco!="plain" else ("plain",did,p,order(eco,v))
                    if group not in slotgroups and len(slotgroups)>=slots:continue
                    slotgroups.add(group)
                done.add((did,eco,p));upgrades.append({"deployment_id":did,"ecosystem":eco,"package":p,"version":v})
            plan={"day":day,"slots":slots,"upgrades":upgrades};s["plans"][str(day)]=plan
            return response(201,{"plan":plan})
        raise Reject(404,"not_found")


class Server(ThreadingHTTPServer):
    request_queue_size=256; daemon_threads=True

def main():
    Server(("0.0.0.0",int(os.environ.get("PORT","8080"))),Handler).serve_forever()

if __name__=="__main__":main()
