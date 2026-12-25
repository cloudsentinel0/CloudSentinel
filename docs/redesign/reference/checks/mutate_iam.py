"""Break one rule at a time in my own checker and list the cases that notice."""
import json,os,types
here=os.path.dirname(os.path.abspath(__file__)); src=open(os.path.join(here,"..","iam_reference.py")).read()
cases=json.load(open(os.path.join(here,"..","..","research","iam-cases.json")))
M=[("Stop at the first unknown check","    return ALL(*res),asked","    return next((r for r in res if r!=YES),YES),asked"),
("Forget the extra checks of a call","for x in rq.get(\"also_requires\",[])]","for x in []]"),
("Treat an unknown Deny as no Deny","deny=[NOT(scan(ident,\"Deny\",rq,ctx,True))","deny=[YES if scan(ident,\"Deny\",rq,ctx,True)!=YES else NO"),
("Treat an unknown Deny as a sure Deny","deny=[NOT(scan(ident,\"Deny\",rq,ctx,True))","deny=[NO if scan(ident,\"Deny\",rq,ctx,True)!=NO else YES"),
("Absent key = unknown key","if v is None: res.append(YES if ife","if v is None: res.append(MAYBE if True else YES if ife"),
("Negated operator on an absent key = false","or (neg and setop!=\"any\") else NO","else NO"),
("Ignore ...IfExists","ife=op.endswith(\"IfExists\"); op=op[:-8] if ife else op","ife=False; op=op[:-8] if op.endswith(\"IfExists\") else op"),
("ForAllValues on an absent key = false","ife or setop==\"all\" or","ife or"),
("List under a negated operator means 'any'","if neg: hits=[not h for h in hits]","if neg: hits=[any(p is not None and not one(op,p,r) for p in pv) for r in aslist(v)]"),
("Ignore permissions boundaries","elif bnd: b=scan([bnd],\"Allow\",rq,ctx,True)","elif bnd: b=YES"),
("Boundary limits every resource policy grant","src=ANY(direct,ALL(role,b,s_)","src=ANY(ALL(direct,b,s_),ALL(role,b,s_)"),
("Boundary does not limit grants to the role ARN","src=ANY(direct,ALL(role,b,s_)","src=ANY(direct,role"),
("Account as Principal counts as a grant","ks=[kind(x) for x in ([\"*\"]","ks=[{\"account\":\"direct\"}.get(kind(x),kind(x)) for x in ([\"*\"]"),
("Identity policy alone opens KMS keys and roles","gate=svc==\"kms\" or (svc==\"sts\" and op.startswith(\"assumerole\"))","gate=False"),
("Both sides needed for AssumeRole in one account","elif same: src=","elif same and svc==\"sts\": src=ALL(idp,b,s_,ANY(direct,role,account))\n    elif same: src="),
("Other account treated like the same account","same=(not anon) and acct(P)==owner","same=(not anon)"),
("SCPs also limit callers from other accounts","if lv[\"account\"]==acct(P): lim","if True: lim"),
("SCPs also limit the management account","and not facts.get(\"principal_account_is_management\")",""),
("One organization level with an Allow is enough","for lv in pol.get(\"scp\",[]):\n            if lv[\"account\"]==acct(P): lim.append(","_sc=[lv for lv in pol.get(\"scp\",[]) if lv[\"account\"]==acct(P)]\n        if _sc: lim.append(ANY(*[scan(l[\"documents\"],\"Allow\",rq,ctx) for l in _sc]))\n        for lv in []:\n            if lv[\"account\"]==acct(P): lim.append("),
("Unreadable SCPs treated as 'no SCPs'","if pol.get(\"scp\")==\"unreadable\": lim.append(MAYBE)","if pol.get(\"scp\")==\"unreadable\": pass"),
("Ignore RCPs","for lv in pol.get(\"rcp\",[]):","for lv in []:"),
("Ignore KMS grants","g=pol.get(\"grants\",[])","g=[]"),
("Read only the 'default' key policy","rbps=[r[\"document\"] for r in pol.get(\"resource\",[]) if","rbps=[r[\"document\"] for r in pol.get(\"resource\",[]) if r.get(\"name\")!=\"AWS_RAM\" and"),
("Any KMS action works across accounts","if not same and not any(glob(x,op) for x in XKMS): src=NO","pass"),
("Any SQS action works across accounts","if svc==\"sqs\" and not same and op in XSQS: src=NO","pass"),
("Square brackets as wildcards (fnmatch)","rx=\"\".join(\".*\" if ch==\"*\" else \".\" if ch==\"?\" else re.escape(ch) for ch in p)","import fnmatch; rx=fnmatch.translate(p)"),
("Action names case-sensitive","any(glob(a,action,True) for a in aslist(st[\"Action\"]))","any(glob(a,action) for a in aslist(st[\"Action\"]))"),
("Variables work without Version","if version!=\"2012-10-17\" or","if"),
("Ignore NotPrincipal","if \"NotPrincipal\" in st:\n        if rq[\"boundary\"]: return \"direct\"","if \"NotPrincipal\" in st:\n        return None"),
("Compare the full role ARN with session ARNs","m.group(2)==P.split(\"/\")[-1]","m.group(2)==P.split(\":role/\")[-1]"),
("Ignore the object owner","if f.get(\"object_ownership\") in(\"ObjectWriter\",\"BucketOwnerPreferred\"):","if False:"),
("Ignore RestrictPublicBuckets","if f.get(\"block_public_access\",{}).get(\"RestrictPublicBuckets\")","if False"),
("Ignore VPC endpoint policies","elif ep: lim.append(","elif False: lim.append("),
("Endpoint policy checked from everywhere","elif ep: lim.append(","elif True: lim.append("),
("Session policy ignored","if ses: s_=","if False: s_="),
("Expect Statement to be a list","for st in aslist(d[\"Statement\"]):\n            if st[\"Effect\"]!=effect","for st in (d[\"Statement\"] if isinstance(d[\"Statement\"],list) else []):\n            if st[\"Effect\"]!=effect"),
("KMS grant wins over a Deny","    return ALL(*deny,*lim,src)","    return YES if (svc==\"kms\" and isinstance(pol.get(\"grants\"),list) and any(x[\"key\"]==R and x[\"grantee\"]==P and any(o.lower()==op for o in x[\"operations\"]) for x in pol[\"grants\"])) else ALL(*deny,*lim,src)"),
("Judge a path call on the parameter, not on the path","checks=[(rq[\"action\"],rq[\"resource\"],","checks=[(rq[\"action\"],facts.get(\"parameters\",{}).get(\"returned\") or facts.get(\"parameters\",{}).get(\"wanted\") or rq[\"resource\"],"),
("Unreadable grants treated as 'no grants'","if g==\"unreadable\": src=ANY(src,MAYBE)","if g==\"unreadable\": pass"),
("Ignore Deny in an identity policy","deny=[NOT(scan(ident,\"Deny\",rq,ctx,True)),","deny=[YES,"),
("Ignore Deny in a resource policy","NOT(scan(rbps,\"Deny\",rq,ctx,rbp={\"direct\",\"role\",\"account\"}))","YES"),
("Ignore Deny in an SCP","deny.append(NOT(scan(lv[\"documents\"],\"Deny\",rq,ctx)))\n    if pol.get(\"rcp\")","pass\n    if pol.get(\"rcp\")"),
("Ignore Deny in a boundary","deny.append(NOT(scan([bnd],\"Deny\",rq,ctx,True)))","pass"),
("Ignore Deny in a session policy","deny.append(NOT(scan(ses,\"Deny\",rq,ctx)))","pass"),
("Ignore Deny in an endpoint policy","deny.append(NOT(scan([pol[\"vpce\"]],\"Deny\",rq,ctx,rbp={\"direct\"})))","pass"),
("SCPs also limit service-linked roles","and \"/aws-service-role/\" not in P",""),
("Deny counts only if it names the caller directly","NOT(scan(rbps,\"Deny\",rq,ctx,rbp={\"direct\",\"role\",\"account\"}))","NOT(scan(rbps,\"Deny\",rq,ctx,rbp={\"direct\"}))"),
("Resource wildcard stops at a slash","return re.fullmatch(rx,s,(re.I if ci else 0)|re.S) is not None","return re.fullmatch(rx.replace(\".*\",\"[^/]*\") if \"/\" in p else rx,s,(re.I if ci else 0)|re.S) is not None"),
("Resource names ignore case","YES if glob(q,resource) else NO","YES if glob(q,resource,True) else NO"),
("Session ARN not recognised in Principal","and m.group(3)==rq.get(\"session\"): return \"direct\"","and False: return \"direct\""),
("Unread boundary treated as no boundary","if bnd==\"unreadable\": b=MAYBE","if bnd==\"unreadable\": b=YES"),
("Unread boundary treated as a no","if bnd==\"unreadable\": b=MAYBE","if bnd==\"unreadable\": b=NO"),
("Unreadable RCPs treated as 'no RCPs'","if pol.get(\"rcp\")==\"unreadable\": lim.append(MAYBE)","if pol.get(\"rcp\")==\"unreadable\": pass"),
("Treat an unknown key as absent","if not known: res.append(MAYBE); continue","if not known: v=None"),
("Treat an unknown condition as true","if not known: res.append(MAYBE); continue","if not known: continue"),
("Ignore conditions in resource policies","cond(st.get(\"Condition\"),ctx,d.get(\"Version\"),rq[\"action\"])","cond(None if rbp is not None else st.get(\"Condition\"),ctx,d.get(\"Version\"),rq[\"action\"])"),
]
rows=[]
for name,a,b in M:
    if src.count(a)<1: print("PATTERN NOT FOUND:",name); continue
    m=types.ModuleType("m"); m.__file__=os.path.join(here,"..","iam_reference.py"); exec(compile(src.replace(a,b),"mut","exec"),m.__dict__)
    hit=[]
    for c in cases:
        try: s=m.NAME[m.call(c)[0]]
        except Exception as e: s="crash"
        if s not in [c["expected"]]+c.get("acceptable",[]): hit.append(c["id"][5:])
    rows.append((name,hit)); print(("ok  " if hit else "MISS"),name,"->",len(hit),"case(s):",", ".join(hit[:8])+(" ..." if len(hit)>8 else ""))
print(len(rows),"broken rules,",sum(1 for r in rows if r[1]),"noticed by at least one case")
raise SystemExit(any(not r[1] for r in rows))
