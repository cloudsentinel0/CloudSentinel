import json, sys
V="vpc-1"; ANY=[{"CidrIp":"0.0.0.0/0"}]
def rule(lo,hi=None,cidr="0.0.0.0/0",proto="tcp",sg=None,pl=None,v6=None):
    r={"IpProtocol":proto,"IpRanges":[{"CidrIp":c} for c in ([cidr] if isinstance(cidr,str) else cidr or [])],"Ipv6Ranges":[{"CidrIpv6":v6}] if v6 else [],
       "PrefixListIds":[{"PrefixListId":pl}] if pl else [],"UserIdGroupPairs":[{"GroupId":sg,"UserId":"111122223333"}] if sg else []}
    if proto!="-1": r.update(FromPort=lo,ToPort=hi if hi is not None else lo)
    return r
ALL_OUT=[rule(0,proto="-1")]
def ne(num,egress,action="allow",cidr="0.0.0.0/0",proto="-1",ports=None,v6=False):
    e={"RuleNumber":num,"Egress":egress,"Protocol":proto,"RuleAction":action,("Ipv6CidrBlock" if v6 else "CidrBlock"):cidr}
    if ports: e["PortRange"]={"From":ports[0],"To":ports[1]}
    return e
DEF=[ne(100,False),ne(32767,False,"deny"),ne(100,True),ne(32767,True,"deny")]
def card(i,inst,sub,priv,sg,pub=None,**k):
    p={"Primary":True,"PrivateIpAddress":priv}
    if pub: p["Association"]={"PublicIp":pub}
    return dict({"NetworkInterfaceId":i,"SubnetId":sub,"VpcId":V,"Attachment":{"InstanceId":inst,"Status":"attached"},"Groups":[{"GroupId":sg}],"PrivateIpAddresses":[p],"Ipv6Addresses":[]},**k)
def sub(i,cidr): return {"SubnetId":i,"VpcId":V,"CidrBlock":cidr}
def srv(i): return {"InstanceId":i,"State":{"Name":"running"}}
LOCAL={"DestinationCidrBlock":"10.0.0.0/16","GatewayId":"local","State":"active"}
base={
 "instances":{"i-web":srv("i-web"),"i-app":srv("i-app")},
 "enis":{"eni-web":card("eni-web","i-web","subnet-pub","10.0.1.10","sg-web","203.0.113.10"),"eni-app":card("eni-app","i-app","subnet-app","10.0.2.10","sg-app")},
 "subnets":{s["SubnetId"]:s for s in (sub("subnet-pub","10.0.1.0/24"),sub("subnet-app","10.0.2.0/24"),sub("subnet-db","10.0.3.0/24"))},
 "vpcs":{V:{"VpcId":V,"CidrBlock":"10.0.0.0/16","Ipv6CidrBlockAssociationSet":[]}},
 "route_tables":{"rtb-main":{"RouteTableId":"rtb-main","VpcId":V,"Associations":[{"Main":True}],"Routes":[LOCAL]},
                 "rtb-pub":{"RouteTableId":"rtb-pub","VpcId":V,"Associations":[{"Main":False,"SubnetId":"subnet-pub"}],"Routes":[LOCAL,{"DestinationCidrBlock":"0.0.0.0/0","GatewayId":"igw-1","State":"active"}]}},
 "nacls":{"acl-default":{"NetworkAclId":"acl-default","VpcId":V,"IsDefault":True,"Associations":[{"SubnetId":s} for s in ("subnet-pub","subnet-app","subnet-db")],"Entries":DEF}},
 "security_groups":{"sg-web":{"GroupId":"sg-web","IpPermissions":[rule(22)],"IpPermissionsEgress":ALL_OUT},
                    "sg-lb":{"GroupId":"sg-lb","IpPermissions":[rule(443)],"IpPermissionsEgress":ALL_OUT},
                    "sg-app":{"GroupId":"sg-app","IpPermissions":[rule(8080,cidr=None,sg="sg-lb")],"IpPermissionsEgress":ALL_OUT},
                    "sg-db":{"GroupId":"sg-db","IpPermissions":[rule(3306,cidr=None,sg="sg-app")],"IpPermissionsEgress":ALL_OUT}},
 "internet_gateways":{"igw-1":{"InternetGatewayId":"igw-1","Attachments":[{"VpcId":V,"State":"available"}]}},
 "prefix_lists":{"pl-office":["198.51.100.0/24"],"pl-cloudfront":["13.32.0.0/15","205.251.192.0/19"]},
 "bpa":{"InternetGatewayBlockMode":"off"},"bpa_exclusions":[],
 "load_balancers":[{"LoadBalancerArn":"arn:lb-1","LoadBalancerName":"lb-1","Scheme":"internet-facing","Type":"application","VpcId":V,"State":{"Code":"active"},"SecurityGroups":["sg-lb"],
                    "AvailabilityZones":[{"ZoneName":"a","SubnetId":"subnet-pub"}],"Listeners":[{"Port":443,"DefaultActions":[{"Type":"forward","TargetGroupArn":"arn:tg-1"}],"Rules":[]}]}],
 "target_groups":{"arn:tg-1":{"TargetGroupArn":"arn:tg-1","Targets":[{"Id":"i-app","Port":8080,"State":"healthy"}]}},
 "accelerators":[],"vpc_origins":[],"igw_firewall":{},
 "databases":{"db-1":{"DBInstanceIdentifier":"db-1","Endpoint":{"Port":3306},"PubliclyAccessible":False,"VpcSecurityGroups":[{"VpcSecurityGroupId":"sg-db","Status":"active"}],
                      "DBSubnetGroup":{"VpcId":V,"Subnets":[{"SubnetIdentifier":"subnet-db"}]}}}}
C=[]
def case(ref,title,ask,expect,change=(),ports=None,why="",later=False,**k):
    c={"id":f"N{len(C)+1:02d}","ref":ref,"title":title,"ask":ask,"change":[list(x) for x in change],"expect":expect}
    if ports is not None: c["ports"]=ports
    if why: c["why"]=why
    c.update(k); C.append(c)
W="internet to i-web"; A="internet to i-app"
SGW="security_groups/sg-web/IpPermissions"; ACL="nacls/acl-default/Entries"; RT="route_tables/rtb-pub/Routes"; LB="load_balancers/0"
def acl(*e): return [("set",ACL,list(e))]
# --- the plain world
case("base","Public address, internet route, port 22 open",W,"allowed",ports=["tcp 22"],why="every gate is open")
case("base","Private server behind an internet-facing load balancer",A,"allowed",ports=["tcp 8080"],why="internet port 443 leads to port 8080 on this server")
# --- address, gateway, route
case("FP1","No route to the internet gateway",W,"denied",[("remove",RT+"/1")],why="route table has no internet route")
case("FP2","Subnet without its own table, main table is private",W,"denied",[("remove","route_tables/rtb-pub/Associations/0")],why="the main table applies")
case("FP2","Subnet without its own table, main table has the internet route",W,"allowed",[("remove","route_tables/rtb-pub/Associations/0"),("append","route_tables/rtb-main/Routes",{"DestinationCidrBlock":"0.0.0.0/0","GatewayId":"igw-1","State":"active"})],ports=["tcp 22"])
case("FP3","Internet route is a black hole",W,"denied",[("set",RT+"/1/State","blackhole")])
case("FP3","Default route goes to a NAT gateway",W,"denied",[("set",RT+"/1",{"DestinationCidrBlock":"0.0.0.0/0","NatGatewayId":"nat-1","State":"active"})],why="a NAT gateway only lets traffic out")
case("FP4","Internet route covers one small range",W,"allowed",[("set",RT+"/1/DestinationCidrBlock","198.51.100.0/24")],ports=["tcp 22"],sources=256,why="only those 256 addresses get a reply")
case("FP4","Small internet route, group allows another range",W,"denied",[("set",RT+"/1/DestinationCidrBlock","198.51.100.0/24"),("set",SGW,[rule(22,cidr="192.0.2.0/24")])])
case("","No internet gateway attached",W,"denied",[("set","internet_gateways/igw-1/Attachments",[])])
case("","No public address",W,"denied",[("remove","enis/eni-web/PrivateIpAddresses/0/Association")])
case("FN8","Public address sits on a second card",W,"allowed",[("remove","enis/eni-web/PrivateIpAddresses/0/Association"),("set","enis/eni-web2",card("eni-web2","i-web","subnet-pub","10.0.1.11","sg-web","203.0.113.11"))],ports=["tcp 22"])
case("FN8","Public address belongs to a second private address",W,"allowed",[("remove","enis/eni-web/PrivateIpAddresses/0/Association"),("append","enis/eni-web/PrivateIpAddresses",{"Primary":False,"PrivateIpAddress":"10.0.1.12","Association":{"PublicIp":"203.0.113.12"}})],ports=["tcp 22"])
case("FP9","The open group sits on another card than the public address",W,"denied",[("set","enis/eni-web/Groups",[{"GroupId":"sg-db"}]),("set","enis/eni-web2",card("eni-web2","i-web","subnet-app","10.0.2.12","sg-web"))])
case("FP12","Server is stopped",W,"allowed",[("set","instances/i-web/State/Name","stopped")],ports=["tcp 22"],latent=True,why="closed now, open again at the next start")
case("","Server is terminated",W,"denied",[("set","instances/i-web/State/Name","terminated")])
# --- block public access, appliances
case("FP6","Block Public Access on, both directions",W,"denied",[("set","bpa/InternetGatewayBlockMode","block-bidirectional")])
case("FP6","Block Public Access on, from outside only",W,"denied",[("set","bpa/InternetGatewayBlockMode","block-ingress")])
X=lambda mode,what="subnet/subnet-pub",state="create-complete":[("set","bpa/InternetGatewayBlockMode","block-bidirectional"),("set","bpa_exclusions",[{"ExclusionId":"x-1","InternetGatewayExclusionMode":mode,"State":state,"ResourceArn":"arn:aws:ec2:us-east-1:111122223333:"+what}])]
case("FP6","Block Public Access on, subnet excluded both ways",W,"allowed",X("allow-bidirectional"),ports=["tcp 22"])
case("FP6","Block Public Access on, whole VPC excluded",W,"allowed",X("allow-bidirectional","vpc/vpc-1"),ports=["tcp 22"])
case("FP6","Block Public Access on, excluded for outgoing traffic only",W,"denied",X("allow-egress"))
case("FP6","Block Public Access on, exclusion already deleted",W,"denied",X("allow-bidirectional",state="delete-complete"))
case("FN6","Block Public Access on, only the load balancer's subnet excluded",A,"allowed",X("allow-bidirectional"),ports=["tcp 8080"],why="the load balancer passes traffic on to subnets that are not excluded")
case("FP7","Internet gateway firewall: outgoing only",W,"denied",[("set","igw_firewall/subnet-pub","outbound-only")])
case("FP7","Internet gateway firewall: both ways",W,"unknown",[("set","igw_firewall/subnet-pub","bidirectional")],why="its rules decide, we do not judge them yet")
case("FP8","A route on the internet gateway sends traffic to an appliance first",W,"unknown",[("set","route_tables/rtb-edge",{"RouteTableId":"rtb-edge","VpcId":V,"Associations":[{"Main":False,"GatewayId":"igw-1"}],"Routes":[LOCAL,{"DestinationCidrBlock":"10.0.1.0/24","GatewayId":"vpce-1","State":"active"}]})])
# --- subnet filters
case("FP5","Subnet filter: deny with a lower number",W,"denied",acl(ne(50,False,"deny",proto="6",ports=(22,22)),*DEF))
case("FP5","Subnet filter: deny with a higher number changes nothing",W,"allowed",acl(ne(200,False,"deny",proto="6",ports=(22,22)),*DEF),ports=["tcp 22"])
case("FP5","Subnet filter: a deny for another port changes nothing",W,"allowed",acl(ne(50,False,"deny",proto="6",ports=(80,80)),*DEF),ports=["tcp 22"])
case("FP5","Subnet filter: only port 443 may come in",W,"denied",acl(ne(100,False,proto="6",ports=(443,443)),ne(32767,False,"deny"),*DEF[2:]))
case("FP5","Subnet filter: nothing may leave",W,"denied",acl(*DEF[:2],ne(32767,True,"deny")))
case("FN14","Subnet filter: one single reply port is open",W,"allowed",acl(*DEF[:2],ne(100,True,proto="6",ports=(443,443)),ne(32767,True,"deny")),ports=["tcp 22"],why="the attacker chooses port 443 as the port to call from")
case("FP5","Subnet filter: replies may only go to one office",W,"allowed",acl(*DEF[:2],ne(100,True,cidr="198.51.100.0/24"),ne(32767,True,"deny")),ports=["tcp 22"],sources=256)
case("FP5","Subnet filter: half of the internet is denied",W,"allowed",acl(ne(50,False,"deny",cidr="0.0.0.0/1"),*DEF),ports=["tcp 22"],sources=1609433088,why="the upper half, minus reserved and private ranges")
case("","Subnet filter: only UDP may come in",W,"denied",acl(ne(100,False,proto="17",ports=(0,65535)),ne(32767,False,"deny"),*DEF[2:]))
# --- security groups
case("","Group allows one office only",W,"allowed",[("set",SGW,[rule(22,cidr="198.51.100.0/24")])],ports=["tcp 22"],sources=256,why="narrow: shown, but not called open to the internet")
case("","Group allows private addresses only",W,"denied",[("set",SGW,[rule(22,cidr="10.0.0.0/8")])])
case("FP13","Group allows another group whose member has a public address",W,"denied",[("set",SGW,[rule(22,cidr=None,sg="sg-lb")])])
case("FN10","Rule for every protocol and port",W,"allowed",[("set",SGW,[rule(0,proto="-1")])],ports=["tcp 0-65535","udp 0-65535"])
case("FN10","Wide port range",W,"allowed",[("set",SGW,[rule(0,65535)])],ports=["tcp 0-65535"])
case("FN12","Internet written as two halves",W,"allowed",[("set",SGW,[rule(22,cidr=["0.0.0.0/1","128.0.0.0/1"])])],ports=["tcp 22"],sources="internet")
case("FN13","Two groups on one card add up",W,"allowed",[("set","enis/eni-web/Groups",[{"GroupId":"sg-db"},{"GroupId":"sg-web"}])],ports=["tcp 22"])
case("FN11","Rule names a prefix list we could read",W,"allowed",[("set",SGW,[rule(22,cidr=None,pl="pl-office")])],ports=["tcp 22"],sources=256)
case("FN11","Rule names a prefix list we could not read",W,"unknown",[("set",SGW,[rule(22,cidr=None,pl="pl-secret")])])
case("","Only ping is open",W,"denied",[("set",SGW,[dict(rule(0,proto="icmp"),FromPort=8,ToPort=0)])],why="no TCP or UDP port to connect to")
# --- IPv6
v6=[("remove","enis/eni-web/PrivateIpAddresses/0/Association"),("set","enis/eni-web/Ipv6Addresses",[{"Ipv6Address":"2001:db8:1234:1a00::10"}]),
    ("set","vpcs/vpc-1/Ipv6CidrBlockAssociationSet",[{"Ipv6CidrBlock":"2001:db8:1234:1a00::/56","Ipv6AddressAttribute":"public"}]),
    ("append",RT,{"DestinationIpv6CidrBlock":"::/0","GatewayId":"igw-1","State":"active"}),("append",ACL,ne(101,False,cidr="::/0",v6=True)),("append",ACL,ne(101,True,cidr="::/0",v6=True)),("set",SGW,[rule(22,cidr=None,v6="::/0")])]
case("FN7","IPv6 only: no public IPv4 address at all",W,"allowed",v6,ports=["tcp 22"])
case("FN7","IPv6 open, but the subnet filter has no IPv6 rule",W,"denied",[c for c in v6 if c[1]!=ACL])
case("FP3","IPv6 route goes to an egress-only gateway",W,"denied",[("append",RT,{"DestinationIpv6CidrBlock":"::/0","EgressOnlyInternetGatewayId":"eigw-1","State":"active"}) if c[1]==RT else c for c in v6])
case("FP11","IPv6 address from a private block",W,"denied",[("set",c[1],[dict(c[2][0],Ipv6AddressAttribute="private")]) if "Ipv6Cidr" in c[1] else c for c in v6])
case("FP10","Card drops all internet gateway traffic",W,"denied",v6+[("set","enis/eni-web/DenyAllIgwTraffic",True)])
# --- load balancers
case("FP15","Load balancer is internal",A,"denied",[("set",LB+"/Scheme","internal")])
case("FP16","Listener only redirects",A,"denied",[("set",LB+"/Listeners/0/DefaultActions",[{"Type":"redirect"}])])
case("FP16","Group gets weight 0",A,"denied",[("set",LB+"/Listeners/0/DefaultActions",[{"Type":"forward","ForwardConfig":{"TargetGroups":[{"TargetGroupArn":"arn:tg-1","Weight":0},{"TargetGroupArn":"arn:tg-2","Weight":100}]}}])])
case("","Only a rule forwards, the default answer is fixed",A,"allowed",[("set",LB+"/Listeners/0/DefaultActions",[{"Type":"fixed-response"}]),("set",LB+"/Listeners/0/Rules",[{"Actions":[{"Type":"forward","TargetGroupArn":"arn:tg-1"}]}])],ports=["tcp 8080"])
case("FP17","Target is registered but unused",A,"denied",[("set","target_groups/arn:tg-1/Targets/0/State","unused")])
case("FN5","Every target is unhealthy",A,"allowed",[("set","target_groups/arn:tg-1/Targets/0/State","unhealthy")],ports=["tcp 8080"],why="the load balancer then sends traffic to all of them")
case("","Load balancer asks for a login first",A,"unknown",[("set",LB+"/Listeners/0/DefaultActions",[{"Type":"authenticate-cognito"},{"Type":"forward","TargetGroupArn":"arn:tg-1"}])])
case("","Listener port is closed in the load balancer's group",A,"denied",[("set","security_groups/sg-lb/IpPermissions",[rule(80)])])
case("","Server does not accept the load balancer",A,"denied",[("set","security_groups/sg-app/IpPermissions",[rule(9090,cidr=None,sg="sg-lb")])])
case("","Server accepts the load balancer's address range",A,"allowed",[("set","security_groups/sg-app/IpPermissions",[rule(8080,cidr="10.0.1.0/24")])],ports=["tcp 8080"])
case("","Target is registered by address",A,"allowed",[("set","target_groups/arn:tg-1/Targets/0/Id","10.0.2.10")],ports=["tcp 8080"])
case("FN4","Network load balancer without a security group",A,"allowed",[("set",LB+"/Type","network"),("set",LB+"/SecurityGroups",[]),("set","security_groups/sg-app/IpPermissions",[rule(8080)])],ports=["tcp 8080"])
case("","One of two load balancer subnets is private",A,"allowed",[("append",LB+"/AvailabilityZones",{"ZoneName":"b","SubnetId":"subnet-db"})],ports=["tcp 8080"],why="one public side is enough")
case("","Every load balancer subnet is private",A,"denied",[("set",LB+"/AvailabilityZones",[{"ZoneName":"b","SubnetId":"subnet-db"}])])
# --- doors without any public address
acc=lambda **k:[("set","load_balancers",[]),("set","security_groups/sg-app/IpPermissions",[rule(8080)]),("set","accelerators",[{"Name":"acc-1","Enabled":k.get("on",True),"DnsName":"a.example","Listeners":[{"PortRanges":[{"FromPort":443,"ToPort":443}],"EndpointGroups":[{"PortOverrides":[{"ListenerPort":443,"EndpointPort":8080}],"EndpointDescriptions":[{"EndpointId":"i-app","Weight":k.get("w",128)}]}]}]}])]
case("FN1","Global Accelerator leads to a private server",A,"allowed",acc(),ports=["tcp 8080"],why="no public address and no internet route needed")
case("FN1","Accelerator, and the subnet filter denies everything",A,"allowed",acc()+acl(ne(32767,False,"deny"),ne(32767,True,"deny")),ports=["tcp 8080"],why="the subnet filter is skipped on this door")
case("FN1","Accelerator is switched off",A,"denied",acc(on=False))
case("FN1","Accelerator gives the server weight 0",A,"denied",acc(w=0))
case("FN1","Accelerator, Block Public Access is on",A,"denied",acc()+[("set","bpa/InternetGatewayBlockMode","block-bidirectional")])
cf=lambda on=True,perm=None:[("set","load_balancers",[]),("set","security_groups/sg-app/IpPermissions",[perm or rule(8080,cidr=None,pl="pl-cloudfront")]),("set","vpc_origins",[{"Id":"vo-1","Arn":"arn:aws:ec2:us-east-1:111122223333:instance/i-app","HTTPPort":8080,"HTTPSPort":8080,"CloudFrontLists":["pl-cloudfront"],"ServiceGroups":["sg-cf"],"Distributions":[{"Id":"E1","Enabled":on}]}])]
case("FN2","CloudFront private origin, group allows CloudFront's list",A,"allowed",cf(),ports=["tcp 8080"])
case("FN2","CloudFront private origin, group allows CloudFront's own group",A,"allowed",cf(perm=rule(8080,cidr=None,sg="sg-cf")),ports=["tcp 8080"])
case("FN2","CloudFront private origin, the entries of CloudFront's list were not read",A,"allowed",cf()+[("remove","prefix_lists/pl-cloudfront")],ports=["tcp 8080"],why="the list is AWS's own, its ID is enough")
case("FN2","CloudFront private origin, distribution is off",A,"denied",cf(on=False))
case("FN2","CloudFront private origin, incoming subnet rules deny everything",A,"allowed",cf()+acl(ne(32767,False,"deny"),*DEF[2:]),ports=["tcp 8080"],why="incoming rules are skipped, outgoing ones are not")
case("FN2","CloudFront private origin, outgoing subnet rules deny everything",A,"denied",cf()+acl(*DEF[:2],ne(32767,True,"deny")))
# --- inside the network
D="i-app to db-1"
case("base","Server and database, the group names the server's group",D,"allowed",why="sg-db accepts sg-app on 3306")
case("base","The web server is not in that group","i-web to db-1","denied")
case("","Database accepts everyone",'i-web to db-1',"allowed",[("set","security_groups/sg-db/IpPermissions",[rule(3306)])],why="this is why closing the internet can still leave the inside open")
case("","Database accepts the subnet's addresses","i-web to db-1","allowed",[("set","security_groups/sg-db/IpPermissions",[rule(3306,cidr="10.0.1.0/24")])])
case("","The server may not open connections",D,"denied",[("set","security_groups/sg-app/IpPermissionsEgress",[rule(443)])])
case("FN15","Same subnet: the subnet filter does not act",D,"allowed",acl(ne(32767,False,"deny"),ne(32767,True,"deny"))+[("set","databases/db-1/DBSubnetGroup/Subnets",[{"SubnetIdentifier":"subnet-app"}])])
case("FN15","Other subnet: the subnet filter does act",D,"denied",acl(ne(32767,False,"deny"),ne(32767,True,"deny")))
case("FP18","Classic load balancer in the server's own subnet: the filter still acts",A,"denied",[("set",LB+"/Type","classic"),("set",LB+"/AvailabilityZones",[{"ZoneName":"a","SubnetId":"subnet-pub"}]),("set","enis/eni-app/SubnetId","subnet-pub"),("set","enis/eni-app/PrivateIpAddresses/0/PrivateIpAddress","10.0.1.20")]+acl(ne(90,False,"deny",cidr="10.0.1.0/24"),*DEF))
case("","A narrower route sends the traffic to an appliance",D,"unknown",[("append","route_tables/rtb-main/Routes",{"DestinationCidrBlock":"10.0.3.0/24","NetworkInterfaceId":"eni-fw","State":"active"})])
# --- refused calls
for tab,name in (("route_tables","route tables"),("security_groups","security groups"),("nacls","subnet filters"),("internet_gateways","internet gateways"),("bpa","Block Public Access"),("enis","network cards")):
    case("refused",f"The {name} could not be read",W,"unknown",[("unread",tab)])
case("refused","Security groups could not be read, but there is no route",W,"denied",[("unread","security_groups"),("remove",RT+"/1")],why="a sure no beats a gap")
case("refused","Load balancers could not be read, the server is a target",A,"unknown",[("unread","load_balancers")],blind=True,why="nothing says yes, but one place was not checked: shown as an open end, not as a possible path")
case("refused","Load balancers could not be read, but no target group holds this server",W,"denied",[("unread","load_balancers"),("set",SGW,[])],why="the target groups were read, so no load balancer can lead here")
json.dump({"about":"One small network. Every case changes something and asks one question. change = [set|append|remove|unread, path, value]. ref = row in 01-ec2-data.md. ports = what the server itself receives. sources = how many addresses may connect.","base":base,"cases":C},open(sys.argv[1],"w"),indent=1)
print(len(C),"cases")
