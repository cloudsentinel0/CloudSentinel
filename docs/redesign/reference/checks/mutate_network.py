"""Break the network model in one small way at a time. Every break must be noticed by the 93 cases."""
import subprocess, sys, pathlib, shutil, tempfile, os
from concurrent.futures import ThreadPoolExecutor
src=pathlib.Path(__file__).resolve().parents[1]; CASES=str(src.parent/"research"/"network-cases.json"); code=(src/"network.py").read_text()
M=[("ignore IGW",'return no(f"{vpc_id} has no internet gateway")','return yes()'),
("ignore BPA",'return no(f"Block Public Access is on ({mode})")','return yes()'),
("egress exclusion counts",'and x["InternetGatewayExclusionMode"] == "allow-bidirectional"','and x["InternetGatewayExclusionMode"].startswith("allow")'),
("exclusion state ignored",'x["State"] in ("create-complete", "update-complete") and ',''),
("vpc exclusion missed",'in (subnet_id, vpc_id)','in (subnet_id,)'),
("firewall ignored",'if kind == "outbound-only":','if False:'),
("firewall rules ignored",'return unknown("internet gateway firewall", f"its rules decide for {subnet_id}")','return yes()'),
("edge route ignored",'if hit and hit[1].get("GatewayId") != "local":\n            target','if False:\n            target'),
("main table missed",'return own or main','return own'),
("main table always",'return own or main','return main or own'),
("blackhole ignored",' and r.get("State", "active") == "active":',':'),
("any gateway route is fine",'str(r.get("GatewayId", "")).startswith("igw-") and','(r.get("GatewayId") or r.get("NatGatewayId") or r.get("EgressOnlyInternetGatewayId")) != "local" and'),
("nacl order ignored",'key=lambda e: e["RuleNumber"])','key=lambda e: e["RuleAction"])'),
("nacl reply ignored",'if not reply:\n                    nacl_blocked = True\n                    continue\n                src = reply','pass'),
("nacl wants every reply port",'reply = ip.union(reply, nacl_pass(nacl, True, proto, x, y, inside))','reply = nacl_pass(nacl, True, proto, x, y, inside)'),
("nacl protocol ignored",'if not proto_ok(e["Protocol"], proto):\n            continue\n        pr','pr'),
("nacl port ignored",'if str(e["Protocol"]) != "-1" and pr and not (pr["From"] <= first and last <= pr["To"]):','if False:'),
("sg protocol ignored",'if not proto_ok(p["IpProtocol"], proto):\n                continue\n            if str','if str'),
("group reference counts for the internet",'if pair["GroupId"] in member_sgs:\n                    add = ip.union(add, member_ips)','add = ip.INTERNET'),
("prefix list gap ignored",'unread.append(pl["PrefixListId"])','pass'),
("ipv6 rules ignored",'*[ip.cidr(r["CidrIpv6"]) for r in p.get("Ipv6Ranges", [])]','*[]'),
("deny all igw ignored",'if e.get("DenyAllIgwTraffic"):','if False:'),
("private ipv6 ignored",'if private:','if False:'),
("only first address",'for pa in e["PrivateIpAddresses"]:\n            public','for pa in e["PrivateIpAddresses"][:1]:\n            public'),
("terminated ignored",'if state in ("terminated", "shutting-down"):','if False:'),
("internal lb is fine",'if lb["Scheme"] != "internet-facing"','if False'),
("weight 0 ignored",'if all(g.get("Weight", 1) == 0 for g in fw):','if False:'),
("unused ignored",'if t.get("State") == "unused":','if False:'),
("unhealthy means closed",'if t.get("State") == "unused":','if t.get("State") != "healthy":'),
("rules forgotten",'ls["DefaultActions"] + [a for r in ls.get("Rules", []) for a in r["Actions"]]','ls["DefaultActions"]'),
("login ignored",'if any(a["Type"].startswith(("authenticate-", "jwt-")) for a in actions):','if False:'),
("listener port ignored",'if ports and not any(p[0] == "tcp" and p[1] <= port <= p[2] for p in ports):','if False:'),
("target by address missed",'if t["Id"] != instance_id and t["Id"] not in ips:','if t["Id"] != instance_id:'),
("server group ignored behind lb",'if not ip.intersect(src, zones):\n            parts','if False:\n            parts'),
("nlb without group closed",'sg_required=needs_group','sg_required=True'),
("all lb subnets must be open",'a = ALL(*front, *gates, ANY(*sides))','a = ALL(*front, *gates, *sides)'),
("classic lb same subnet",'always=lb["Type"] == "classic"','always=False'),
("filter inside a subnet",'if from_subnet == to_subnet and not always:','if False:'),
("filter between subnets ignored",'if from_subnet == to_subnet and not always:','if True:'),
("accelerator off ignored",'if acc["Enabled"] else no','if True else no'),
("accelerator weight ignored",'if ep.get("Weight", 128) == 0:','if False:'),
("accelerator ignores bpa",'a = ALL(*gates, guarded(gate_igw, net, e["VpcId"]), guarded(gate_bpa, net, e["SubnetId"], e["VpcId"]),\n                                        guarded(open_to','a = ALL(*gates, guarded(gate_igw, net, e["VpcId"]),\n                                        guarded(open_to'),
("distribution off ignored",'live = [d for d in o["Distributions"] if d["Enabled"]]','live = o["Distributions"]'),
("cloudfront reply ignored",'yes() if out else no(f"{n[\'NetworkAclId\']} lets no reply out")','yes()'),
("cloudfront list not known",'ip.intersect(src, who) or named','ip.intersect(src, who)'),
("server egress ignored",'if ip.intersect(out, addr) else no(','if True else no('),
("db group ignored",'if ip.intersect(into, mine) else no(','if True else no('),
("inside appliance ignored",'if hit and hit[1].get("GatewayId") == "local" else unknown(','if True else unknown('),
("load balancer gap is silent",'except NotRead as e:             # we do not know whether a load balancer leads here: nothing says it does\n        return [Door("load balancer", instance_id, "", [], unknown(e.what, f"{e.call} was refused or not made", blind=True))]','except NotRead as e:\n        return []'),
("sources not cut by the route",'allowed_back or everyone)','everyone)'),
("stopped not marked",'state == "stopped"','False')]
def noticed(m):
    name,a,b=m
    assert a in code,name
    with tempfile.TemporaryDirectory() as tmp:
        d=pathlib.Path(tmp); [shutil.copy(src/f,d) for f in ("answers.py","ipsets.py","check_network.py")]
        (d/"network.py").write_text(code.replace(a,b))
        r=subprocess.run([sys.executable,"check_network.py",CASES],cwd=d,capture_output=True,text=True)
    return name,not (r.returncode==0 and r.stdout.strip().endswith("wrong: 0"))
with ThreadPoolExecutor(max(1,(os.cpu_count() or 2)//2)) as pool: rows=list(pool.map(noticed,M))
missed=[n for n,ok in rows if not ok]
for n in missed: print("NOT NOTICED:",n)
print(len(M),"broken versions, not noticed:",len(missed)); sys.exit(bool(missed))
