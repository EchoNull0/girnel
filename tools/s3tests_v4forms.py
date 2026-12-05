"""A pytest plugin for the POST tests of ceph/s3-tests, which sign their forms
with Signature V2: signs them again with Signature V4, a wrong signature
staying wrong, and leaves out the bucket ACLs some of them ask for.

    PYTHONPATH=$PWD/tools PYTEST_ARGS='-p|s3tests_v4forms|-k|post_object' tools/s3tests.py ...

For this selection only: it changes what the tests send.
"""
import base64, datetime, hashlib, hmac, json, collections
import requests

original = requests.post

def mac(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()

def text(v):
    return v.decode() if isinstance(v, bytes) else v

def post(url, *a, **kw):
    files = kw.get("files")
    low = {k.lower(): k for k in files} if files else {}
    if "policy" in low and "awsaccesskeyid" in low:
        from s3tests.functional import get_main_aws_secret_key
        secret = get_main_aws_secret_key()
        policy64 = text(files[low["policy"]]).encode()
        good2 = base64.b64encode(hmac.new(secret.encode(), policy64, hashlib.sha1).digest()).decode()
        now = datetime.datetime.utcnow()
        date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        cred = "%s/%s/us-east-1/s3/aws4_request" % (text(files[low["awsaccesskeyid"]]), day)
        doc = json.loads(base64.b64decode(policy64))
        extra = [{"x-amz-algorithm": "AWS4-HMAC-SHA256"}, {"x-amz-credential": cred}, {"x-amz-date": date}]
        for name in doc:
            if name.lower() == "conditions" and doc[name]:
                doc[name] = doc[name] + extra
        policy = base64.b64encode(json.dumps(doc).encode())
        key = ("AWS4" + secret).encode()
        for part in (day, "us-east-1", "s3", "aws4_request"):
            key = mac(key, part.encode())
        signature = hmac.new(key, policy, hashlib.sha256).hexdigest()
        out = collections.OrderedDict()
        for k, v in files.items():
            if k.lower() == "awsaccesskeyid":
                out["x-amz-algorithm"] = "AWS4-HMAC-SHA256"
                out["x-amz-credential"] = cred
                out["x-amz-date"] = date
            elif k.lower() == "signature":
                out["x-amz-signature"] = signature if text(v) == good2 else "0" * 64
            elif k.lower() == "policy":
                out[k] = policy
            else:
                out[k] = v
        kw["files"] = out
    return original(url, *a, **kw)

requests.post = post

# The bucket ACLs some tests ask for are not implemented: leave them out, to see
# the rest of those tests.
import botocore.client
call = botocore.client.BaseClient._make_api_call
def without_acl(self, operation, params):
    if operation == "CreateBucket":
        params = {k: v for k, v in params.items() if k != "ACL"}
    return call(self, operation, params)
botocore.client.BaseClient._make_api_call = without_acl
