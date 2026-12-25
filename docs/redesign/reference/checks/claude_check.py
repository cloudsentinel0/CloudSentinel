"""Build the real request with the official SDK and catch it before it leaves: nothing is sent."""
import json, httpx2 as httpx, anthropic
from pydantic import BaseModel
class Explanation(BaseModel):
    title: str; what_happens: str; why_it_matters: str; fix_in_words: str; not_checked: list[str]
seen={}
def fake(req):
    seen["url"]=str(req.url); seen["headers"]={k:v for k,v in req.headers.items() if k.startswith("anthropic")}; seen["body"]=json.loads(req.content)
    return httpx.Response(200,json={"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","stop_reason":"end_turn","stop_sequence":None,"usage":{"input_tokens":1,"output_tokens":1},
      "content":[{"type":"text","text":json.dumps({"title":"t","what_happens":"w","why_it_matters":"y","fix_in_words":"f","not_checked":[]})}]})
c=anthropic.Anthropic(api_key="not-a-key",http_client=httpx.Client(transport=httpx.MockTransport(fake)))
r=c.beta.messages.parse(model="claude-opus-5-6",max_tokens=4000,system="rules",messages=[{"role":"user","content":"facts"}],output_format=Explanation,
    output_config={"effort":"medium"},betas=["server-side-fallback-2026-07-01"],extra_body={"fallbacks":"default"})
print(type(r.parsed_output).__name__, r.stop_reason); print(json.dumps(seen["headers"])); b=seen["body"]; print({k:(v if k not in("output_config",) else {"effort":v.get("effort"),"format":v.get("format",{}).get("type")}) for k,v in b.items()})
import inspect; print("fallbacks" in inspect.signature(c.beta.messages.parse).parameters, "output_config" in inspect.signature(c.beta.messages.parse).parameters)
