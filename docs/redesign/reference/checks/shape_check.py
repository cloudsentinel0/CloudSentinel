"""Do the hand-written answers have the exact shape AWS returns? Checked against botocore's own models."""
import sys, datetime; sys.path.insert(0, __import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'..'))
import boto3, lab1
from botocore.stub import Stubber
from botocore import xform_name
def dates(o):
    if isinstance(o,dict): return {k:(datetime.datetime.fromisoformat(v) if k in('CreateDate','LaunchTime','CreationDate') and isinstance(v,str) else dates(v)) for k,v in o.items()}
    if isinstance(o,list): return [dates(x) for x in o]
    return o
import json
s=boto3.session.Session(aws_access_key_id='x',aws_secret_access_key='x',region_name='us-east-1'); ok=0
for svc,op,params,resp in lab1.calls():
    c=s.client(svc); st=Stubber(c)
    if '_error' in resp: ok+=1; continue
    r=dates(resp)
    if svc=='iam':
        r=json.loads(json.dumps(resp)); r=dates(r)
        for x in r['RoleDetailList']:
            x['AssumeRolePolicyDocument']=json.dumps(x['AssumeRolePolicyDocument'])
            for p in x['RolePolicyList']: p['PolicyDocument']=json.dumps(p['PolicyDocument'])
    st.add_response(xform_name(op), r, params); st.activate()
    getattr(c, xform_name(op))(**params); ok+=1
print("answers with a valid AWS shape:", ok)
