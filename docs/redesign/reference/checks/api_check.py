import sys; sys.path.insert(0,__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'..'))
from fastapi.testclient import TestClient
from local_api import Gate, build
g=Gate(8787,5173); code=g.code; app=build(g)
ok=lambda c: TestClient(app,base_url=c)
c=ok("http://127.0.0.1:8787"); O={"origin":"http://127.0.0.1:8787"}
r=[]
r.append(("no cookie",c.get("/api/ping").status_code,401))
r.append(("wrong code",c.post("/api/session",json={"code":"x"},headers=O).status_code,401))
r.append(("other site",c.post("/api/session",json={"code":code},headers={"origin":"https://evil.example"}).status_code,403))
r.append(("no origin",c.post("/api/session",json={"code":code}).status_code,403))
r.append(("right code",c.post("/api/session",json={"code":code},headers=O).status_code,204))
r.append(("code used twice",c.post("/api/session",json={"code":code},headers=O).status_code,401))
r.append(("cookie works",c.get("/api/ping").status_code,200))
r.append(("dns rebinding",c.get("/api/ping",headers={"host":"evil.example:8787"}).status_code,403))
r.append(("dev server host",c.get("/api/ping",headers={"host":"localhost:5173"}).status_code,200))
e=c.get("/api/scans/s1/events"); r.append(("events",e.text.count("event: progress"),3)); r.append(("events type",e.headers["content-type"].split(";")[0],"text/event-stream"))
e=c.get("/api/scans/s1/events",headers={"last-event-id":"1"}); r.append(("events after a reload",e.text.count("event: progress"),1))
for n,a,b in r: print("ok  " if a==b else "BAD ",n,a)
