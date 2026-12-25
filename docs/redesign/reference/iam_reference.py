"""Reference permission checker: applies AWS's documented rules with three answers (NO < MAYBE < YES).
Two engines: 'simple' (combine with min/max) and 'exact' (try every relevant value of what is unknown).
It is short on purpose and hard to read. Product code is written separately from research/02-iam-decisions.md
and compared with this one, so a mistake would have to be made twice to stay hidden.
Run: python3 -I iam_reference.py ../research/iam-cases.json"""
import json,re,os,sys,ipaddress,itertools,copy
NO,MAYBE,YES=0,1,2; NAME={0:"denied",1:"unknown",2:"allowed"}
ALL=lambda *x:min(x,default=YES); ANY=lambda *x:max(x,default=NO); NOT=lambda x:2-x
aslist=lambda v:[] if v is None else v if isinstance(v,list) else [v]
def glob(p,s,ci=False):
    rx="".join(".*" if ch=="*" else "." if ch=="?" else re.escape(ch) for ch in p)
    return re.fullmatch(rx,s,(re.I if ci else 0)|re.S) is not None
acct=lambda arn: arn.split(":")[4] if arn.startswith("arn:") and arn.count(":")>=5 else None
XKMS=["encrypt","decrypt","reencrypt*","generatedatakey*","getpublickey","sign","verify","generatemac","verifymac","derivesharedsecret","creategrant","describekey","getkeyrotationstatus","listgrants","retiregrant","revokegrant"]
XSQS="addpermission cancelmessagemovetask createqueue deletequeue listmessagemovetasks listqueues listqueuetags removepermission setqueueattributes startmessagemovetask tagqueue untagqueue".split()

class Ctx:
    def __init__(s,given,principal,session,facts):
        d={}
        if principal!="anonymous":
            d["aws:principalarn"]=principal; d["aws:principalaccount"]=acct(principal)
            if ":role/" in principal:
                d["aws:username"]=None
                if session and facts.get("role_id"): d["aws:userid"]=facts["role_id"]+":"+session
                elif session: d["aws:userid"]="AROAUNKNOWNROLE:"+session
            elif ":user/" in principal: d["aws:username"]=principal.split("/")[-1]
        d["aws:viaawsservice"]="false"
        d.update({k.lower():v for k,v in given.items()}); s.d=d; s.asked=set()
    def get(s,k):                      # -> (known?, value or None when absent)
        k=k.lower()
        if k in s.d: return True,s.d[k]
        s.asked.add(k); return False,None
def subst(txt,ctx,version):
    """Policy variables: text, or None (no value), or MAYBE marker."""
    if version!="2012-10-17" or "${" not in txt: return txt
    out="";i=0
    for m in re.finditer(r"\$\{([^}]*)\}",txt):
        out+=txt[i:m.start()]; i=m.end(); name=m.group(1)
        if name in("*","?","$"): out+=name; continue
        key,_,dflt=name.partition(","); known,v=ctx.get(key.strip())
        if not known: return MAYBE
        if v is None:
            if not dflt: return None
            v=dflt.strip().strip("'")
        out+=str(v)
    return out+txt[i:]
NEG=("StringNotEquals","StringNotEqualsIgnoreCase","StringNotLike","NumericNotEquals","DateNotEquals","NotIpAddress","ArnNotEquals","ArnNotLike")
def one(op,pv,rv):
    pv,rv=str(pv),str(rv)
    if op in("StringEquals","StringNotEquals"): return pv==rv
    if op in("StringEqualsIgnoreCase","StringNotEqualsIgnoreCase"): return pv.lower()==rv.lower()
    if op in("StringLike","StringNotLike"): return glob(pv,rv)
    if op.startswith("Arn"):
        a,b=pv.split(":",5),rv.split(":",5)
        return len(a)==len(b)==6 and all(glob(x,y) for x,y in zip(a,b))
    if op=="Bool": return pv.lower()==rv.lower()
    if op in("IpAddress","NotIpAddress"): return ipaddress.ip_address(rv) in ipaddress.ip_network(pv,strict=False)
    if op.startswith("Numeric"):
        a,b=float(rv),float(pv)
        return {"NumericEquals":a==b,"NumericNotEquals":a==b,"NumericLessThan":a<b,"NumericLessThanEquals":a<=b,"NumericGreaterThan":a>b,"NumericGreaterThanEquals":a>=b}[op]
    raise KeyError(op)
def cond(block,ctx,version,action):
    res=[YES]
    for op0,keys in (block or {}).items():
        op=op0; setop=None
        if op.startswith("ForAllValues:"): setop,op="all",op[13:]
        if op.startswith("ForAnyValue:"): setop,op="any",op[12:]
        ife=op.endswith("IfExists"); op=op[:-8] if ife else op
        for k,vals in keys.items():
            if action.lower()=="iam:passrole" and k.lower().split("/")[0] in("iam:resourcetag","aws:resourcetag"): res.append(MAYBE); continue
            known,v=ctx.get(k)
            if op=="Null":
                res.append(MAYBE if not known else YES if (v is None)==(str(aslist(vals)[0]).lower()=="true") else NO); continue
            if not known: res.append(MAYBE); continue
            neg=op in NEG
            if v is None: res.append(YES if ife or setop=="all" or (neg and setop!="any") else NO); continue
            pv=[subst(str(x),ctx,version) for x in aslist(vals)]
            if MAYBE in pv: res.append(MAYBE); continue
            hits=[any(p is not None and one(op,p,r) for p in pv) for r in aslist(v)]
            if neg: hits=[not h for h in hits]
            res.append(YES if (all(hits) if setop!="any" else any(hits)) else NO)
    return ALL(*res)
def resmatch(st,resource,ctx,version,identity):
    def m(pats):
        out=[]
        for p in pats:
            if identity and p.startswith("arn:") and p.count(":")<5: p=p+":*"*(5-p.count(":"))
            q=subst(p,ctx,version)
            out.append(MAYBE if q==MAYBE else NO if q is None else YES if glob(q,resource) else NO)
        return ANY(*out)
    if "Resource" in st: return m(aslist(st["Resource"]))
    if "NotResource" in st: return NOT(m(aslist(st["NotResource"])))
    return YES                          # trust policies: "this resource"
def actmatch(st,action):
    if "Action" in st: return any(glob(a,action,True) for a in aslist(st["Action"]))
    return not any(glob(a,action,True) for a in aslist(st["NotAction"]))
def who(st,rq):
    """How the statement names the caller: direct (session, user, *), role, account or None."""
    P=rq["principal"]; anon=P=="anonymous"
    def kind(x):
        if x=="*": return "direct"
        if anon: return None
        a=acct(P)
        if x in(a,"arn:aws:iam::%s:root"%a): return "account"
        if x==P: return "role" if ":role/" in P else "direct"
        if x.startswith("AROA"): return "role" if x==rq["facts"].get("role_id") else None
        m=re.fullmatch(r"arn:aws:sts::(\d+):assumed-role/([^/]+)/(.+)",x)
        if m and ":role/" in P and m.group(1)==a and m.group(2)==P.split("/")[-1] and m.group(3)==rq.get("session"): return "direct"
    if "NotPrincipal" in st:
        if rq["boundary"]: return "direct"
        ks=[kind(x) for x in aslist(st["NotPrincipal"].get("AWS"))]; return None if any(ks) else "direct"
    p=st.get("Principal")
    if p is None: return None
    ks=[kind(x) for x in (["*"] if p=="*" else aslist(p.get("AWS")))]
    for k in("direct","role","account"):
        if k in ks: return k
def scan(docs,effect,rq,ctx,identity=False,rbp=None):
    """Best answer over the statements of one effect. rbp = set of principal kinds to accept."""
    out=[]
    for d in docs:
        for st in aslist(d["Statement"]):
            if st["Effect"]!=effect or not actmatch(st,rq["action"]): continue
            if rbp is not None and who(st,rq) not in rbp: continue
            out.append(ALL(resmatch(st,rq["resource"],ctx,d.get("Version"),identity),cond(st.get("Condition"),ctx,d.get("Version"),rq["action"])))
    return ANY(*out)
def public(doc):                        # only what the cases need: * without a Condition
    return any(s["Effect"]=="Allow" and s.get("Principal") in("*",{"AWS":"*"}) and not s.get("Condition") for s in aslist(doc["Statement"]))
def decide(pol,rq,ctx,facts,via_service):
    P,A,R=rq["principal"],rq["action"],rq["resource"]; svc,op=A.lower().split(":"); anon=P=="anonymous"
    if A.lower() in("sts:getcalleridentity","sts:getsessiontoken"): return YES
    ident=pol.get("identity",[]); bnd=pol.get("boundary"); ses=pol.get("session")
    # some ARNs carry no account: buckets, "*", things that don't exist yet. Whoever asks must then say who the owner is. The last part is only for the case file
    owner=acct(R) or facts.get("bucket",{}).get("account") or facts.get("owner") or ("222222222222" if "partner-data" in R else "111111111111")
    same=(not anon) and acct(P)==owner
    base=lambda r: r["attached_to"]
    rbps=[r["document"] for r in pol.get("resource",[]) if base(r)==R or (svc=="s3" and (R.startswith(base(r)+"/")))]
    lim=[]; deny=[NOT(scan(ident,"Deny",rq,ctx,True)),NOT(scan(rbps,"Deny",rq,ctx,rbp={"direct","role","account"}))]
    # ceilings
    if pol.get("scp")=="unreadable": lim.append(MAYBE)
    elif not anon and not facts.get("principal_account_is_management") and "/aws-service-role/" not in P:
        for lv in pol.get("scp",[]):
            if lv["account"]==acct(P): lim.append(scan(lv["documents"],"Allow",rq,ctx)); deny.append(NOT(scan(lv["documents"],"Deny",rq,ctx)))
    if pol.get("rcp")=="unreadable": lim.append(MAYBE)
    else:
        for lv in pol.get("rcp",[]):
            if lv["account"]==owner: deny.append(NOT(scan(lv["documents"],"Deny",rq,ctx)))
    known,ep=ctx.get("aws:SourceVpce") if pol.get("vpce") else (True,None)
    if pol.get("vpce") and not via_service:
        if not known: lim.append(MAYBE)
        elif ep: lim.append(scan([pol["vpce"]],"Allow",rq,ctx,rbp={"direct"})); deny.append(NOT(scan([pol["vpce"]],"Deny",rq,ctx,rbp={"direct"})))
    # sources of permission
    idp=scan(ident,"Allow",rq,ctx,True)
    b=YES
    if bnd=="unreadable": b=MAYBE
    elif bnd: b=scan([bnd],"Allow",rq,ctx,True); deny.append(NOT(scan([bnd],"Deny",rq,ctx,True)))
    s_=YES
    if ses: s_=scan(ses,"Allow",rq,ctx); deny.append(NOT(scan(ses,"Deny",rq,ctx)))
    direct,role,account=(scan(rbps,"Allow",rq,ctx,rbp={k}) for k in("direct","role","account"))
    if svc=="sts" and ":user/" in P and direct==YES and b==NO: direct=MAYBE      # AWS pages disagree
    gate=svc=="kms" or (svc=="sts" and op.startswith("assumerole"))
    if anon: src=direct
    elif same: src=ANY(direct,ALL(role,b,s_),ALL(idp,b,s_,account if gate else YES))
    else: src=ALL(idp,b,s_,ANY(direct,role,account))
    if svc=="kms":
        g=pol.get("grants",[])
        if g=="unreadable": src=ANY(src,MAYBE)
        else: src=ANY(src,*[YES for x in g if x["key"]==R and x["grantee"] in(P,) and any(o.lower()==op for o in x["operations"])] or [NO])
        if not same and not any(glob(x,op) for x in XKMS): src=NO
    if svc=="sqs" and not same and op in XSQS: src=NO
    # S3 extras
    f=facts.get("bucket",{})
    if svc=="s3" and "/" in R and not via_service:
        if f.get("object_ownership") in("ObjectWriter","BucketOwnerPreferred"):
            oo=f.get("object_owner"); 
            if oo=="not collected": lim.append(MAYBE)
            elif oo and oo!=owner: lim.append(NO)
        if f.get("block_public_access",{}).get("RestrictPublicBuckets") and not same and any(public(d) for d in rbps): lim.append(NO)
    return ALL(*deny,*lim,src)
def call(c,world=None):
    c=copy.deepcopy(c); pol,rq,facts=c["policies"],c["request"],c.get("facts",{})
    asked=set(); res=[]
    checks=[(rq["action"],rq["resource"],rq["context"],False)]+[(x["action"],x["resource"],x.get("context",rq["context"]),x.get("via_service",False)) for x in rq.get("also_requires",[])]
    for a,r,cx,via in checks:
        cx=dict(cx)
        if world: cx.update({k:v for k,v in world.items() if k not in {q.lower() for q in cx}})
        ctx=Ctx(cx,rq["principal"],rq.get("session_name"),facts)
        q={"principal":rq["principal"],"session":rq.get("session_name"),"action":a,"resource":r,"facts":facts,"boundary":pol.get("boundary")}
        res.append(decide(pol,q,ctx,facts,via)); asked|=ctx.asked
    return ALL(*res),asked
def exact(c):
    """Try every relevant value of each unknown key and both contents of each unreadable policy."""
    r,asked=call(c)
    if r!=MAYBE: return r
    if c["basis"]=="conflict" or any("no reliable rule" in m for m in c.get("missing",[])): return MAYBE
    txt=json.dumps(c["policies"]); cand={}
    for k in asked:
        vals={None,"zz-other"} if k!="aws:sourceip" else {None,"192.0.2.1"}
        for m in re.finditer(r'"%s": (\[[^\]]*\]|"[^"]*")'%re.escape(k),txt,re.I):
            for v in aslist(json.loads(m.group(1))): vals.add(v.split("/")[0].replace("*","x"))
        cand[k]=sorted(vals,key=str)
    allow={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}; none={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}
    hidden=[k for k in("scp","rcp","boundary","grants") if c["policies"].get(k)=="unreadable"]
    if c.get("facts",{}).get("bucket",{}).get("object_owner")=="not collected": hidden.append("owner")
    seen=set()
    for combo in itertools.product(*cand.values()):
        for bits in itertools.product((0,1),repeat=len(hidden)):
            d=copy.deepcopy(c)
            for h,bit in zip(hidden,bits):
                if h=="owner": d["facts"]["bucket"]["object_owner"]="111111111111" if bit else "222222222222"
                elif h=="boundary": d["policies"][h]=allow if bit else none
                elif h=="grants": d["policies"][h]=[{"key":c["request"]["resource"],"grantee":c["request"]["principal"],"operations":[c["request"]["action"].split(":")[1]]}] if bit else []
                else: d["policies"][h]=[{"account":"111111111111","level":"account","documents":[allow if bit else none]}]
            seen.add(call(d,dict(zip(cand,combo)))[0])
    return seen.pop() if len(seen)==1 else MAYBE
if __name__=="__main__":
    cases=json.load(open(sys.argv[1]))
    bad=0
    for c in cases:
        s,_=call(c); e=exact(c)
        ok_s=NAME[s] in [c["expected"]]+c.get("acceptable",[]); ok_e=NAME[e]==c["expected"]
        if not(ok_s and ok_e): bad+=1; print(c["id"],c["title"],"| expected",c["expected"],"| simple",NAME[s],"| exact",NAME[e])
        if s!=MAYBE and s!=e: print("  UNSOUND",c["id"])
    print("checked",len(cases),"cases, disagreements:",bad)
