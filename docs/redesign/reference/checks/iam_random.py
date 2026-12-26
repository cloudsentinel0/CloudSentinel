"""Random small policies: do the properties in research/02-iam-decisions.md always hold? Usage: iam_random.py [how many] [seed]"""
import sys,random,copy,os,types,json,itertools,time
here=os.path.dirname(os.path.abspath(__file__)); SRC=open(os.path.join(here,"..","iam_reference.py")).read()
def load(src=SRC):
    m=types.ModuleType("m"); m.__file__=os.path.join(here,"..","iam_reference.py"); exec(compile(src,"check","exec"),m.__dict__); return m
N=int(sys.argv[1]) if len(sys.argv)>1 else 20000; SEED=int(sys.argv[2]) if len(sys.argv)>2 else 20261224; R=random.Random(SEED)
ROLE="arn:aws:iam::111111111111:role/app"; IID="i-0123456789abcdef0"; SESS="arn:aws:sts::111111111111:assumed-role/app/"+IID; EXT="arn:aws:iam::222222222222:role/partner"
B="arn:aws:s3:::data"
def cnd():
    return R.choice([None,None,{"StringEquals":{"aws:SourceVpce":"vpce-1"}},{"StringNotEquals":{"aws:SourceVpce":"vpce-1"}},{"StringEqualsIfExists":{"aws:SourceVpce":"vpce-2"}},{"Null":{"aws:SourceVpce":"true"}},{"StringLike":{"aws:PrincipalTag/team":"re*"}},{"StringNotEquals":{"aws:PrincipalTag/team":"red"}}])
def st(effect=None,principal=False):
    s={"Effect":effect or R.choice(["Allow","Allow","Deny"]),"Action":R.choice(["s3:GetObject","s3:*","*",["s3:PutObject","s3:Get*"],"s3:PutObject"]),"Resource":R.choice(["*",B+"/*",B+"/a.csv",B+"/b/*"])}
    if principal: s["Principal"]=R.choice(["*",{"AWS":ROLE},{"AWS":SESS},{"AWS":"111111111111"},{"AWS":EXT},{"AWS":"222222222222"}])
    c=cnd()
    if c: s["Condition"]=c
    return s
D=lambda ss:{"Version":"2012-10-17","Statement":ss}
def world():
    P=R.choice([ROLE,ROLE,ROLE,EXT]); pol={"identity":[D([st() for _ in range(R.randint(1,2))]) for _ in range(R.randint(0,2))]}
    if R.random()<.6: pol["resource"]=[{"attached_to":B,"document":D([st(principal=True) for _ in range(R.randint(1,3))])}]
    if R.random()<.4: pol["boundary"]=D([st() for _ in range(R.randint(1,2))])
    if R.random()<.3: pol["session"]=[D([st()])]
    if R.random()<.4: pol["scp"]=[{"account":P.split(":")[4],"level":str(i),"documents":[D([st() for _ in range(R.randint(1,2))])]} for i in range(R.randint(1,3))]
    ctx={}
    if R.random()<.5: ctx["aws:SourceVpce"]=R.choice([None,"vpce-1","vpce-2"])
    if R.random()<.5: ctx["aws:PrincipalTag/team"]=R.choice([None,"red","blue"])
    return {"id":"x","title":"x","basis":"documented","policies":pol,"request":{"principal":P,"session_name":IID,"action":"s3:GetObject","resource":B+"/a.csv","context":ctx},"facts":{}}
def add(c,layer,s):
    d=copy.deepcopy(c); p=d["policies"]
    if layer=="identity": p["identity"].append(D([s]))
    elif layer=="resource": p.setdefault("resource",[{"attached_to":B,"document":D([])}])[0]["document"]["Statement"].append(s)
    elif layer=="boundary": p["boundary"]["Statement"].append(s)
    return d
def run(m,N,exact=True):
    R.seed(SEED); f=lambda c:m.call(c)[0]
    bad={}; n=0; cnt={0:0,1:0,2:0}; exact_better=0
    def chk(name,ok,c):
            if not ok: bad.setdefault(name,[]).append(c)
    t=time.time()
    for _ in range(N):
        c=world(); r=f(c); n+=1; cnt[r]+=1
        layers=["identity","resource"]+(["boundary"] if "boundary" in c["policies"] else [])
        for L in layers:
            chk("adding a Deny never increases access",f(add(c,L,st("Deny",L=="resource")))<=r,c)
            chk("adding an Allow never decreases access",f(add(c,L,st("Allow",L=="resource")))>=r,c)
        d=copy.deepcopy(c); had="boundary" in d["policies"]
        if not had: d["policies"]["boundary"]=D([st(),st()]); chk("adding a boundary never increases access",f(d)<=r,c)
        d=copy.deepcopy(c); d["policies"].setdefault("scp",[]).append({"account":c["request"]["principal"].split(":")[4],"level":"x","documents":[D([st(),st()])]}); chk("adding an organization level never increases access",f(d)<=r,c)
        if "session" not in c["policies"]: d=copy.deepcopy(c); d["policies"]["session"]=[D([st()])]; chk("adding a session policy never increases access",f(d)<=r,c)
        d=copy.deepcopy(c)
        for p in d["policies"]["identity"]: R.shuffle(p["Statement"])
        R.shuffle(d["policies"]["identity"]); chk("order never matters",f(d)==r,c)
        d=copy.deepcopy(c); d["policies"]["identity"]=[D([s for p in c["policies"]["identity"] for s in p["Statement"]])] if c["policies"]["identity"] else []; chk("one policy or several with the same statements",f(d)==r,c)
        d=copy.deepcopy(c); d["request"]["action"]="S3:GETOBJECT"; chk("action case never matters",f(d)==r,c)
        d=json.loads(json.dumps(c).replace('"111111111111"}','"arn:aws:iam::111111111111:root"}')); chk("account ID and root ARN as Principal are the same",f(d)==r,c)
        d=copy.deepcopy(c); al=[s for p in d["policies"]["identity"] for s in p["Statement"] if s["Effect"]=="Allow" and "Condition" in s]
        if al: al[0].pop("Condition"); chk("removing a condition from an Allow never decreases access",f(d)>=r,c)
        if r!=1:
            for k,vals in (("aws:SourceVpce",[None,"vpce-1","vpce-2","vpce-9"]),("aws:PrincipalTag/team",[None,"red","blue"])):
                if k not in c["request"]["context"]:
                    for v in vals:
                        d=copy.deepcopy(c); d["request"]["context"][k]=v; chk("a sure answer never changes when an unknown becomes known",f(d)==r,c)
        elif exact:
            e=m.exact(c)
            if e!=1: exact_better+=1
        d=copy.deepcopy(c); d["request"]["also_requires"]=[{"action":"kms:Decrypt","resource":"arn:aws:kms:us-east-1:111111111111:key/k","context":{}}]; chk("a further required check never increases access",f(d)<=r,c)
        x=copy.deepcopy(c); x["request"].update(action="kms:Decrypt",resource="arn:aws:kms:us-east-1:111111111111:key/k",context={},also_requires=[{"action":"s3:GetObject","resource":B+"/a.csv","context":c["request"]["context"]}]); chk("order of the required checks never matters",f(x)==f(d),c)
        # properties with a known answer
        ALLOW={"Effect":"Allow","Action":"*","Resource":"*"}; DENY={"Effect":"Deny","Action":"*","Resource":"*"}; OTHER={"Effect":"Allow","Action":"sqs:*","Resource":"*"}
        P=c["request"]["principal"]; mine=P.split(":")[4]; every=lambda s:dict(s,Principal="*"); L=lambda acc,*s:{"account":acc,"level":"z","documents":[D(list(s))]}
        def w(**k):
            d=copy.deepcopy(c); d["policies"].update(k); return d
        KA="a Deny on everything gives denied, in every policy type that applies"
        chk(KA,f(add(c,"identity",DENY))==0,c); chk(KA,f(add(c,"resource",every(DENY)))==0,c)
        chk(KA,f(w(boundary=D([ALLOW,DENY])))==0,c); chk(KA,f(w(session=[D([ALLOW,DENY])]))==0,c)
        chk(KA,f(w(scp=[L(mine,ALLOW,DENY)]))==0,c); chk(KA,f(w(rcp=[L("111111111111",every(ALLOW),every(DENY))]))==0,c)
        d=w(vpce=D([every(ALLOW),every(DENY)])); d["request"]["context"]["aws:SourceVpce"]="vpce-1"; chk(KA,f(d)==0,c)
        d=w(vpce=D([every(ALLOW),every(DENY)])); d["request"]["context"]["aws:SourceVpce"]=None; g=copy.deepcopy(c); g["request"]["context"]["aws:SourceVpce"]=None; chk("a policy that does not apply changes nothing",f(d)==f(g),c)
        chk("a policy that does not apply changes nothing",f(w(scp=c["policies"].get("scp",[])+[L("333333333333",DENY)],rcp=[L("333333333333",every(DENY))]))==r,c)
        d=w(); d["policies"].pop("resource",None); nores=f(d)
        if mine!="111111111111":
            chk("across accounts both sides must allow",nores==0,c); chk("across accounts both sides must allow",f(w(identity=[]))==0,c)
        for k,v in (("boundary",D([OTHER])),("session",[D([OTHER])])):
            d=w(**{k:v}); d["policies"].pop("resource",None); chk("without a resource policy, a limit that lacks the action gives denied",f(d)==0,c)
        d=w(scp=[L(mine,OTHER)]); chk("an organization level that lacks the action gives denied",f(d)==0,c)
        d=w(scp="unreadable"); chk("unreadable SCPs never give allowed",f(d)<2,c); d=w(rcp="unreadable"); chk("unreadable SCPs never give allowed",f(d)<2,c)
        free={"identity":[],"scp":[],"rcp":[]}
        if mine=="111111111111":
            for who_,lim_,want in (({"AWS":ROLE},False,2),({"AWS":ROLE},True,0),({"AWS":SESS},True,2),("*",True,2),({"AWS":"111111111111"},False,0)):
                d={**copy.deepcopy(c),"policies":{**free,"resource":[{"attached_to":B,"document":D([dict(ALLOW,Principal=who_)])}],**({"boundary":D([OTHER])} if lim_ else {})}}
                chk("table 1.3: session, user and * go around a limit, the role ARN does not",f(d)==want,c)
    return bad,cnt,exact_better,time.time()-t
if __name__=="__main__":
    bad,cnt,better,sec=run(load(),N)
    for k,v in bad.items(): print(k,json.dumps(v[0])[:900])
    print("seed",SEED,"| cases",sum(cnt.values()),"| denied/unknown/allowed",cnt[0],cnt[1],cnt[2],"| unknown only for the simple engine",better,"| violations:",{k:len(v) for k,v in bad.items()} or "none")
    raise SystemExit(any(bad.values()))
