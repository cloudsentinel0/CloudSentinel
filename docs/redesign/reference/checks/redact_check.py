"""Plants logins everywhere AWS lets people type text, and checks that none of them survives, in any spelling."""
import base64, gzip, json, sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from redact import clean, fingerprint, look
KEY, wrong = b"test-key", 0
b64 = lambda s: base64.b64encode(s if isinstance(s, bytes) else s.encode()).decode()
# Made up, and put together here so that no scanner takes this file for a leak
KID, SEC = "AKIA" + "QYLPMN5HEXAMPLE7", "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Q\n-----END RSA " + "PRIVATE KEY-----"
GH, SLACK = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "xoxb-" + "123456789012-abcdefGHIJKL"
P = [f"Plant3d-{i:02d}!x" for i in range(20)]


def check(story, ok, note=""):
    global wrong; wrong += not ok; print("ok   " if ok else "WRONG", story, "|", note)


def gone(story, call, content, plants, kinds):
    out, finds = clean(call, content, KEY); text = json.dumps(out) + json.dumps(finds)
    left = [p for p in plants for form in (p, b64(p), b64(p)[:-4], p[::-1], json.dumps(p)[1:-1]) if form and form in text]
    got = sorted({f["kind"] for f in finds})
    check(story, not left and set(kinds) <= set(got), f"found {[f['kind'] + (':' + f['name'] if f.get('name') else '') for f in finds]}" + (f" LEFT {left}" if left else ""))
    return out, finds


ud = lambda s: {"InstanceId": "i-0a", "UserData": {"Value": b64(s)}}
IA = "ec2:DescribeInstanceAttribute"
gone("start script with AWS keys", IA, ud(f"#!/bin/bash\nexport AWS_ACCESS_KEY_ID={KID}\nexport AWS_SECRET_ACCESS_KEY={SEC}\n"), [KID, SEC], ["aws_key", "aws_secret"])
gone("database address with a password", IA, ud(f"DATABASE_URL=postgres://admin:{P[0]}@db.example.internal:5432/app"), [P[0]], ["url_with_password"])
gone("password in quotes, in YAML and in JSON", IA, ud(f"password: '{P[1]}'\n{{\"db_password\": \"{P[2]}\"}}\nMYSQL_PWD=\"{P[3]}\""), P[1:4], ["password"])
gone("password with spaces in quotes", IA, ud(f"DB_PASSWORD=\"two words {P[4]}\""), [P[4], "two words"], ["password"])
gone("private key", IA, ud("cat > key.pem <<EOF\n" + PEM + "\nEOF"), PEM.split("\n")[1:2], ["private_key"])
gone("private key that is cut off", IA, ud(PEM.split("-----END")[0]), PEM.split("\n")[1:2], ["private_key"])
gone("tokens", IA, ud(f"git clone https://{GH}@github.com/a/b\ncurl -H 'Authorization: Bearer {SLACK}'"), [GH, SLACK], ["token"])
gone("on the command line", IA, ud(f"mysql -h db -u root -p{P[5]} app\ncurl -u admin:{P[6]} https://x"), P[5:7], ["password"])
gone("zipped start script", IA, {"UserData": {"Value": b64(gzip.compress(f"secret_token={P[7]}".encode()))}}, [P[7]], ["password"])
m = MIMEMultipart(); m.attach(MIMEText(f"#!/bin/bash\nAPI_KEY={P[8]}", "x-shellscript")); m.attach(MIMEText("#cloud-config\nruncmd: [ls]", "cloud-config"))
gone("start script in several parts", IA, ud(m.as_string()), [P[8]], ["password"])
gone("Windows start script", IA, ud(f"<powershell>\r\n$password = \"{P[9]}\"\r\n</powershell>"), [P[9]], ["password"])
gone("Windows start script in UTF-16", IA, {"UserData": {"Value": b64(f"$AdminPassword = '{P[10]}'".encode("utf-16"))}}, [P[10]], ["password"])
out, finds = gone("function variables", "lambda:ListFunctions", {"Functions": [{"FunctionName": "pay", "Environment": {"Variables": {"DB_PASSWORD": P[11], "STAGE": "prod", "WEBHOOK": f"https://hooks:{P[12]}@x.example.com/a", "ODD": P[13]}}}]}, P[11:14], ["password", "url_with_password"])
check("names of variables stay, no value does", list(out["Functions"][0]["Environment"]["Variables"]) == ["DB_PASSWORD", "STAGE", "WEBHOOK", "ODD"] and "prod" not in json.dumps(out), "")
gone("stack parameter and output", "cloudformation:DescribeStacks", {"Stacks": [{"StackName": "s", "Parameters": [{"ParameterKey": "MasterPassword", "ParameterValue": P[14]}], "Outputs": [{"OutputKey": "Url", "OutputValue": f"redis://:{P[15]}@c:6379"}]}]}, P[14:16], ["password", "url_with_password"])
gone("launch template", "ec2:DescribeLaunchTemplateVersions", {"LaunchTemplateVersions": [{"LaunchTemplateData": {"UserData": b64(f"token={P[16]}")}}]}, [P[16]], ["password"])
gone("tag and description on a server", "ec2:DescribeInstances", {"Reservations": [{"Instances": [{"Tags": [{"Key": "root-password", "Value": P[17]}, {"Key": "Name", "Value": "web"}], "Description": f"see mysql://a:{P[18]}@h/x"}]}]}, P[17:19], ["password"])
gone("description of a firewall rule", "ec2:DescribeSecurityGroups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": f"temp, password: {P[19]}"}]}]}]}, [P[19]], ["password"])
gone("other flags", IA, ud(f"tool --db-password {P[0]} --api-key '{P[1]}'\nrequirepass {P[2]}"), P[0:3], ["password"])

# What must stay exactly as it is
pol = {"Policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue", "ssm:GetParameter"], "Resource": "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-password-AbCdEf"}]})}
for call, c in (("s3:GetBucketPolicy", pol), ("iam:ListAccessKeys", {"AccessKeyMetadata": [{"AccessKeyId": KID, "Status": "Active"}]}), ("ec2:DescribeInstances", {"Tags": [{"Key": "secret-ref", "Value": "arn:aws:secretsmanager:us-east-1:111122223333:secret:x"}, {"Key": "password", "Value": ""}]})):
    out, finds = clean(call, c, KEY); check(f"{call} is not touched", out == c and not finds, "")
quiet = "#!/bin/bash\nyum install -y httpd\necho \"password policy: $PASSWORD\"\nDB_PASSWORD=${DB_PASSWORD}\nTOKEN=$(curl -X PUT http://169.254.169.254/latest/api/token)\nSECRET=<your-secret>\npassword=changeme\n# the secret is in the vault, password rotation is on\npasswd root\nmkdir -p /opt/app\nssh -p 2222 host\nssh -p2222 host\nmysql --version\n"
check("placeholders and variables are not logins", look(quiet, KEY) == [], str(look(quiet, KEY)))
ptr = look("DB=$(aws secretsmanager get-secret-value --secret-id arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf)", KEY)
check("a pointer to a secret is a link, not a login", [f["kind"] for f in ptr] == ["pointer"], str(ptr))
a, b = look(f"key {KID}", KEY)[0], look(f"other text {KID} here", KEY)[0]
check("the same key has the same fingerprint everywhere", a["fingerprint"] == b["fingerprint"] == fingerprint(KEY, KID) != fingerprint(b"another", KID), a["hint"])
bomb = b64(gzip.compress(b"0" * 60_000_000)); out, _ = clean(IA, {"UserData": {"Value": bomb}}, KEY); check("a zip bomb is cut short", out["UserData"]["Value"]["characters"] <= 1_000_000, "")
print(f"wrong {wrong}"); sys.exit(wrong > 0)
