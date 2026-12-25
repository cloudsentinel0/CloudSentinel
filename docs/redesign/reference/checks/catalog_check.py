"""Checks the call catalogue against boto3's own service definitions. No network, no AWS account.
Usage: python checks/catalog_check.py [folder with AWS's service reference files] [SecurityAudit policy JSON]
Every call exists, its parameters are spelled right, required ones are there, the list and the paging are where we say.
With the two extra files: every permission exists and is one that only reads or lists, and what SecurityAudit does not cover."""
import collections, fnmatch, json, pathlib, sys
import botocore.session, yaml
here = pathlib.Path(__file__).resolve().parent
cat = yaml.safe_load(open(here.parent / "catalogue.yaml")); args = [a for a in sys.argv[1:] if not a.startswith("--")]
s = botocore.session.get_session(); loader = s.get_component("data_loader"); bad = []; n = collections.Counter(); models = {}; perms = {}
KEYS = {"batch", "about", "page", "rows", "send", "takes", "none", "may", "where"}


def dig(shape, path):
    for p in path.split("."):
        if shape is None or p not in getattr(shape, "members", {}): return None
        shape = shape.members[p]
    return shape


for group, calls in cat.items():
    for name, c in calls.items():
        svc, op = name.split(":"); n["calls"] += 1; n[f"batch {c.get('batch')}"] += 1
        no = lambda t: bad.append(f"{name}: {t}")
        if set(c) - KEYS or not {"batch", "about", "page"} <= set(c): no(f"odd or missing keys {set(c) ^ KEYS}")
        if c.get("where", "region") not in ("region", "global", "item"): no("where?")
        try: m = models.setdefault(svc, s.get_service_model(svc)).operation_model(op)
        except Exception as e: no(f"does not exist ({type(e).__name__})"); continue
        inp = m.input_shape.members if m.input_shape else {}; need = set(m.input_shape.required_members) if m.input_shape else set()
        sent = set(c.get("send", {})) | set(c.get("takes", []))
        if sent - set(inp): no(f"unknown parameters {sent - set(inp)}")
        if need - sent: no(f"required but not sent: {need - sent}")
        if "IncludeManagedResources" in inp and "IncludeManagedResources" not in sent: no("IncludeManagedResources is not sent, AWS may hide things")
        rows = c.get("rows", []); rows = rows if isinstance(rows, list) else [rows]
        for r in rows:
            shape = dig(m.output_shape, r)
            if shape is None or shape.type_name != "list": no(f"no list called {r} in the answer")
        try: pages = loader.load_service_model(svc, "paginators-1")["pagination"].get(op)
        except Exception: pages = None
        tokens = [t for t in ("NextToken", "nextToken", "Marker", "NextMarker", "ContinuationToken", "position") if t in (m.output_shape.members if m.output_shape else {})]
        if c["page"] == "auto":
            if not pages: no("boto3 has no paginator for it")
            else:
                keys = pages["result_key"] if isinstance(pages["result_key"], list) else [pages["result_key"]]
                if set(rows) - set(keys): no(f"paginator returns {keys}, not {rows}")
        elif c["page"] in ("all", "one"):
            if pages: no("boto3 has a paginator, use page: auto")
            elif tokens and svc != "s3": no(f"the answer has {tokens}, so it comes in pages")
        elif dig(m.output_shape, c["page"]) is None: no(f"no token {c['page']} in the answer")
        if c.get("may") != "-": perms.setdefault(c.get("may", f"{s.get_service_model(svc).signing_name if svc not in ('elbv2', 'elb') else 'elasticloadbalancing'}:{op}"), name)
n["permissions"] = len(perms)
if args:
    have, needs = {}, {}
    for f in pathlib.Path(args[0]).glob("*.json"):
        j = json.load(open(f))
        if not isinstance(j, dict) or "Actions" not in j: continue
        have[j["Name"]] = {a["Name"]: a.get("Annotations", {}).get("Properties", {}) for a in j["Actions"]}
        for o in j.get("Operations") or []:           # AWS's own table: which call checks which permission
            for sdk in o.get("SDK") or [{}]:
                needs[(sdk.get("Name") or j["Name"], o["Name"])] = {f"{a['Service']}:{a['Name']}" for a in o.get("AuthorizedActions") or []}
    for p, name in perms.items():
        said = needs.get(tuple(name.split(":")))
        # AWS's table has one line for two calls with the same name. The S3 user guide says the account-wide one needs s3:GetAccountPublicAccessBlock
        if name == "s3control:GetPublicAccessBlock": said = {p}
        if said and p not in said: bad.append(f"{name}: we say {p}, AWS says {said}")
        if said and said - {p}: print(f"note: {name} may also check {', '.join(sorted(said - {p}))}")
        n["confirmed by AWS's table"] += bool(said)
    unknown = [p for p in perms if p.split(":")[0] not in have]
    for p, name in perms.items():
        a, b = p.split(":")
        if a in have and b not in have[a]: bad.append(f"{name}: AWS has no permission {p}")
        elif a in have and (have[a][b].get("IsWrite") or have[a][b].get("IsPermissionManagement")): bad.append(f"{name}: {p} is not read-only")
    print("no reference file here for:", ", ".join(sorted({p.split(':')[0] for p in unknown})) or "none")
if len(args) > 1:
    doc = json.load(open(args[1])); st = doc.get("Statement") or doc["PolicyVersion"]["Document"]["Statement"]
    allowed = [a.lower() for x in st if x["Effect"] == "Allow" for a in (x["Action"] if isinstance(x["Action"], list) else [x["Action"]])]
    print("not in AWS's SecurityAudit policy:", ", ".join(p for p in sorted(perms) if not any(fnmatch.fnmatchcase(p.lower(), a) for a in allowed)) or "none")
print(*bad, sep="\n"); print(", ".join(f"{k} {v}" for k, v in sorted(n.items())), "| problems", len(bad)); sys.exit(bool(bad))
