#!/usr/bin/env python3
"""End-to-end test of a girnel binary with the AWS SDK for Python.

usage: sdk-test.py PATH-TO-GIRNEL      (needs boto3)
"""
import base64, datetime, hashlib, http.client, io, os, shutil, socket, subprocess, sys, tempfile, time
import urllib.parse, zlib

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, binary, data, *options):
        self.port = free_port()
        self.proc = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port, *options], env=ENV)
        for _ in range(200):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        self.stop()
        raise SystemExit("server did not start")

    def client(self, secret="testsecret", signature=None):
        return boto3.client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key=secret,
            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1},
                          signature_version=signature,
                          proxies={}))

    def stop(self):
        self.proc.kill()
        self.proc.wait()


def expect(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        got = e.response["Error"]["Code"]
        assert got == code, "expected %s, got %s" % (code, got)
        return
    raise AssertionError("expected %s, but the call succeeded" % code)


def refusal_during_upload(server):
    """A client that reads only after it has sent everything still gets the
    refusal, and the connection stays good."""
    c = socket.create_connection(("127.0.0.1", server.port), timeout=20)
    try:
        c.sendall(b"PUT /demo/refused HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % (32 << 20))
        for _ in range(32):
            c.sendall(bytes(1 << 20))
        answers = http.client.HTTPResponse(c)
        answers.begin()
        assert answers.status == 403, answers.status
        answers.read()
        c.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        answers = http.client.HTTPResponse(c)
        answers.begin()
        assert answers.status == 403, answers.status
    finally:
        c.close()


def unreadable_header(server):
    """A header value that is not UTF-8 is refused in words a client can read."""
    c = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        for expect_header in ({}, {"Expect": "100-continue"}):
            c.request("PUT", "/demo/latin", body=b"x",
                      headers=dict({"x-amz-meta-a": "caf\xe9"}, **expect_header))
            r = c.getresponse()
            body = r.read()
            assert r.status == 400 and b"<Code>InvalidArgument</Code>" in body, (r.status, body)
            assert b"x-amz-meta-a" in body, body
    finally:
        c.close()


def delimited(s3):
    r = s3.list_objects_v2(Bucket="demo", Delimiter="/")
    prefixes = [p["Prefix"] for p in r["CommonPrefixes"]]
    assert prefixes == ["./", "a/", "한글/"], prefixes
    assert "a" in [o["Key"] for o in r["Contents"]]
    for operation in ("list_objects", "list_objects_v2"):
        pages = s3.get_paginator(operation).paginate(
            Bucket="demo", Delimiter="/", PaginationConfig={"PageSize": 1})
        got = []
        for page in pages:
            got += [p["Prefix"] for p in page.get("CommonPrefixes", [])]
        assert got == prefixes, (operation, got)


def ranges(s3, big):
    def get(r):
        return s3.get_object(Bucket="demo", Key="big", Range=r)
    g = get("bytes=100-299999")
    assert g["Body"].read() == big[100:300000]
    assert g["ContentRange"] == "bytes 100-299999/%d" % len(big)
    assert g["ResponseMetadata"]["HTTPStatusCode"] == 206
    assert get("bytes=-5")["Body"].read() == big[-5:]
    assert get("bytes=%d-" % (len(big) - 3))["Body"].read() == big[-3:]
    expect("InvalidRange", s3.get_object, Bucket="demo", Key="big", Range="bytes=%d-" % len(big))


def copies(s3):
    s3.copy_object(Bucket="demo", Key="copy of a", CopySource={"Bucket": "demo", "Key": "sp ace+plus"})
    g = s3.get_object(Bucket="demo", Key="copy of a")
    assert g["Body"].read() == b"data of sp ace+plus" and g["Metadata"] == {"who": "me"}
    s3.copy_object(Bucket="demo", Key="copy of a", CopySource="demo/copy of a",
                   MetadataDirective="REPLACE", Metadata={"who": "you"})
    assert s3.head_object(Bucket="demo", Key="copy of a")["Metadata"] == {"who": "you"}
    expect("InvalidRequest", s3.copy_object, Bucket="demo", Key="a", CopySource="demo/a")
    expect("NoSuchKey", s3.copy_object, Bucket="demo", Key="a", CopySource="demo/nothing")
    s3.delete_object(Bucket="demo", Key="copy of a")


def versioning(s3):
    b = {"Bucket": "versions"}
    s3.create_bucket(**b)
    assert "Status" not in s3.get_bucket_versioning(**b)
    assert "VersionId" not in s3.put_object(Key="k", Body=b"plain", **b)
    s3.put_bucket_versioning(VersioningConfiguration={"Status": "Enabled"}, **b)
    assert s3.get_bucket_versioning(**b)["Status"] == "Enabled"
    one = s3.put_object(Key="k", Body=b"one", **b)["VersionId"]
    two = s3.put_object(Key="k", Body=b"two", IfMatch='"%s"' % hashlib.md5(b"one").hexdigest(), **b)["VersionId"]

    def body(**kwargs):
        return s3.get_object(Key="k", **b, **kwargs)["Body"].read()
    assert (body(), body(VersionId=one), body(VersionId="null")) == (b"two", b"one", b"plain")
    r = s3.delete_object(Key="k", **b)
    marker = r["VersionId"]
    assert r["DeleteMarker"]
    try:
        s3.get_object(Key="k", **b)
        raise AssertionError("read a deleted object")
    except ClientError as e:
        headers = e.response["ResponseMetadata"]["HTTPHeaders"]
        assert e.response["Error"]["Code"] == "NoSuchKey"
        assert headers["x-amz-delete-marker"] == "true" and headers["x-amz-version-id"] == marker
    expect("MethodNotAllowed", s3.get_object, Key="k", VersionId=marker, **b)
    expect("NoSuchVersion", s3.get_object, Key="k", VersionId="0" * 32, **b)
    assert "Contents" not in s3.list_objects_v2(**b)
    # A deleted key is absent to a condition too.
    s3.put_object(Key="k", Body=b"three", IfNoneMatch="*", **b)
    pages = s3.get_paginator("list_object_versions").paginate(PaginationConfig={"PageSize": 1}, **b)
    versions, markers = [], []
    for page in pages:
        versions += [(v["VersionId"], v["IsLatest"]) for v in page.get("Versions", [])]
        markers += [v["VersionId"] for v in page.get("DeleteMarkers", [])]
    assert [v[1] for v in versions] == [True, False, False, False], versions
    assert [v[0] for v in versions][1:] == [two, one, "null"] and markers == [marker]
    r = s3.copy_object(Key="restored", CopySource={"Key": "k", "VersionId": one, **b}, **b)
    assert r["CopySourceVersionId"] == one and r["VersionId"] != one
    s3.copy_object(Key="k", CopySource={"Key": "k", "VersionId": two, **b}, **b)
    assert body() == b"two"
    expect("InvalidRequest", s3.copy_object, Key="x", CopySource={"Key": "k", "VersionId": marker, **b}, **b)
    up = s3.create_multipart_upload(Key="k", **b)["UploadId"]
    etag = s3.upload_part(Key="k", UploadId=up, PartNumber=1, Body=b"parts", **b)["ETag"]
    done = {"Key": "k", "UploadId": up, "MultipartUpload": {"Parts": [{"PartNumber": 1, "ETag": etag}]}, **b}
    made = s3.complete_multipart_upload(**done)["VersionId"]
    assert s3.complete_multipart_upload(**done)["VersionId"] == made
    assert body(VersionId=made) == b"parts"

    s3.put_bucket_versioning(VersioningConfiguration={"Status": "Suspended"}, **b)
    assert "VersionId" not in s3.put_object(Key="k", Body=b"suspended", **b)
    assert (body(), body(VersionId="null"), body(VersionId=made)) == (b"suspended", b"suspended", b"parts")
    r = s3.delete_object(Key="k", **b)
    assert r["DeleteMarker"] and r["VersionId"] == "null"
    expect("BucketNotEmpty", s3.delete_bucket, **b)
    r = s3.delete_objects(Delete={"Objects": [{"Key": "restored"}]}, **b)
    assert r["Deleted"][0]["DeleteMarker"] and r["Deleted"][0]["DeleteMarkerVersionId"] == "null"
    while True:
        page = s3.list_object_versions(MaxKeys=3, **b)
        found = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if not found:
            break
        assert "Errors" not in s3.delete_objects(Delete={"Objects": found}, **b)
    s3.delete_bucket(**b)


def multipart(s3, server):
    # The SDK's transfer manager: multipart upload, ranged download, multipart copy.
    data = os.urandom(23 * 1024 * 1024 + 11)
    with tempfile.TemporaryDirectory() as d:
        source, back = os.path.join(d, "in"), os.path.join(d, "out")
        with open(source, "wb") as f:
            f.write(data)
        s3.upload_file(source, "demo", "m", ExtraArgs={"ContentType": "x/y"})
        h = s3.head_object(Bucket="demo", Key="m")
        assert h["ETag"].endswith('-3"') and h["ContentType"] == "x/y", h
        s3.download_file("demo", "m", back)
        with open(back, "rb") as f:
            assert f.read() == data
    p = s3.head_object(Bucket="demo", Key="m", PartNumber=3)
    assert p["PartsCount"] == 3 and p["ContentLength"] == len(data) - 16 * 1024 * 1024, p
    s3.copy({"Bucket": "demo", "Key": "m"}, "demo", "m2")
    assert s3.get_object(Bucket="demo", Key="m2")["Body"].read() == data

    up = s3.create_multipart_upload(Bucket="demo", Key="k")["UploadId"]
    small = [s3.upload_part(Bucket="demo", Key="k", UploadId=up, PartNumber=n, Body=b"tiny")
             for n in (1, 2)]
    parts = [{"PartNumber": n + 1, "ETag": r["ETag"]} for n, r in enumerate(small)]
    listed = s3.list_parts(Bucket="demo", Key="k", UploadId=up, MaxParts=1)
    assert listed["IsTruncated"] and listed["Parts"][0]["Size"] == 4
    assert [u["UploadId"] for u in s3.list_multipart_uploads(Bucket="demo")["Uploads"]] == [up]
    done = dict(Bucket="demo", Key="k", UploadId=up)
    expect("EntityTooSmall", s3.complete_multipart_upload, MultipartUpload={"Parts": parts}, **done)
    expect("InvalidPartOrder", s3.complete_multipart_upload,
           MultipartUpload={"Parts": parts[::-1]}, **done)
    expect("InvalidPart", s3.complete_multipart_upload,
           MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": '"%s"' % ("0" * 32)}]}, **done)
    expect("NoSuchUpload", s3.list_parts, Bucket="demo", Key="other", UploadId=up)
    expect("NoSuchUpload", s3.list_parts, Bucket="demo", Key="k", UploadId="../../objects")
    s3.upload_part_copy(PartNumber=3, CopySource="demo/m", CopySourceRange="bytes=5-14", **done)
    s3.complete_multipart_upload(
        MultipartUpload={"Parts": [{"PartNumber": 3, "ETag": s3.list_parts(**done)["Parts"][2]["ETag"]}]},
        **done)
    assert s3.get_object(Bucket="demo", Key="k")["Body"].read() == data[5:15]
    expect("NoSuchUpload", s3.list_parts, **done)
    # Asking again, after a lost answer, succeeds; asking for something else does not.
    again = {"Parts": [{"PartNumber": 3, "ETag": '"%s"' % hashlib.md5(data[5:15]).hexdigest()}]}
    s3.complete_multipart_upload(MultipartUpload=again, **done)
    expect("NoSuchUpload", s3.complete_multipart_upload, MultipartUpload={"Parts": parts}, **done)

    up = s3.create_multipart_upload(Bucket="demo", Key="gone")["UploadId"]
    s3.upload_part(Bucket="demo", Key="gone", UploadId=up, PartNumber=1, Body=b"x")
    s3.abort_multipart_upload(Bucket="demo", Key="gone", UploadId=up)
    assert not s3.list_multipart_uploads(Bucket="demo").get("Uploads")
    expect("404", s3.head_object, Bucket="demo", Key="gone")
    for key in ("m", "m2", "k"):
        s3.delete_object(Bucket="demo", Key=key)


def early_answers(s3):
    """An answer given without 100 Continue closes the connection, so that the
    SDK cannot carry its status over to the next request."""
    def closed(r):
        return r["ResponseMetadata"]["HTTPHeaders"].get("connection") == "close"
    assert closed(s3.put_object(Bucket="demo", Key="empty", Body=io.BytesIO(b"")))
    r = s3.put_object(Bucket="demo", Key="empty", Body=b"")
    assert closed(r) and r["ETag"] == '"%s"' % hashlib.md5(b"").hexdigest()
    try:
        s3.put_object(Bucket="other", Key="k", Body=b"unread")
    except ClientError as e:
        assert e.response["Error"]["Code"] == "NoSuchBucket" and closed(e.response), e.response
    else:
        raise AssertionError("expected NoSuchBucket")
    assert not closed(s3.put_object(Bucket="demo", Key="empty", Body=b"read")), "kept alive"
    s3.put_object(Bucket="demo", Key="empty", Body=b"")


def conditions(s3):
    """Writes and deletions that depend on what is there now."""
    at = dict(Bucket="demo", Key="cond")
    tag = s3.put_object(Body=b"one", IfNoneMatch="*", **at)["ETag"]
    expect("PreconditionFailed", s3.put_object, Body=b"two", IfNoneMatch="*", **at)
    expect("PreconditionFailed", s3.put_object, Body=b"two", IfMatch='"x"', **at)
    expect("NoSuchKey", s3.put_object, Bucket="demo", Key="absent", Body=b"x", IfMatch=tag)
    expect("PreconditionFailed", s3.copy_object, CopySource="demo/a", IfNoneMatch="*", **at)
    assert s3.get_object(**at)["Body"].read() == b"one"
    new = s3.put_object(Body=b"two", IfMatch=tag, **at)["ETag"]
    expect("PreconditionFailed", s3.delete_object, IfMatch=tag, **at)
    r = s3.delete_objects(Bucket="demo", Delete={"Objects": [{"Key": "cond", "ETag": tag}]})
    assert r["Errors"][0]["Code"] == "PreconditionFailed", r
    assert s3.get_object(**at)["Body"].read() == b"two"
    # A completion that loses leaves the upload to be tried again.
    up = s3.create_multipart_upload(**at)["UploadId"]
    part = s3.upload_part(UploadId=up, PartNumber=1, Body=b"joined", **at)
    done = dict(UploadId=up, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}, **at)
    expect("PreconditionFailed", s3.complete_multipart_upload, IfNoneMatch="*", **done)
    expect("PreconditionFailed", s3.complete_multipart_upload, IfMatch=tag, **done)
    s3.complete_multipart_upload(IfMatch=new, **done)
    assert s3.get_object(**at)["Body"].read() == b"joined"
    s3.delete_object(IfMatch="*", **at)
    expect("404", s3.head_object, **at)


def checksums(s3):
    """Every algorithm the SDK can compute here, checked by both sides: the
    server on upload, the SDK on download."""
    algorithms = ["CRC32", "SHA1", "SHA256"]
    try:
        import awscrt  # CRC32C and CRC64NVME need it
        algorithms += ["CRC32C", "CRC64NVME"]
    except ImportError:
        print("sdk test: no awscrt, CRC32C and CRC64NVME not tried with the SDK")
    data = os.urandom(11 * 1024 * 1024 + 3)
    for a in algorithms:
        field, at = "Checksum" + a, dict(Bucket="demo", Key="sum " + a)
        for body in (b"", b"hello", io.BytesIO(data)):
            sent = s3.put_object(Body=body, ChecksumAlgorithm=a, **at)[field]
            got = s3.get_object(ChecksumMode="ENABLED", **at)
            got["Body"].read()  # raises if the SDK disagrees
            assert got[field] == sent and got["ChecksumType"] == "FULL_OBJECT", got
        expect("BadDigest", s3.put_object, Body=b"other", **{field: sent}, **at)
        assert s3.head_object(ChecksumMode="ENABLED", **at)[field] == sent
        assert field not in s3.head_object(**at)
        assert field not in s3.get_object(Range="bytes=0-3", ChecksumMode="ENABLED", **at)
        copy = s3.copy_object(Bucket="demo", Key="sum copy", CopySource=at)["CopyObjectResult"]
        assert copy[field] == sent, copy
        s3.delete_object(Bucket="demo", Key="sum copy")

        # In parts: composed from the parts' checksums, or over the whole.
        kinds = {"CRC64NVME": ["FULL_OBJECT"], "CRC32": ["COMPOSITE", "FULL_OBJECT"],
                 "CRC32C": ["COMPOSITE", "FULL_OBJECT"]}.get(a, ["COMPOSITE"])
        for kind in kinds:
            up = s3.create_multipart_upload(ChecksumAlgorithm=a, ChecksumType=kind, **at)
            assert (up["ChecksumAlgorithm"], up["ChecksumType"]) == (a, kind), up
            up = up["UploadId"]
            parts = []
            for n, piece in enumerate((data[:6 << 20], data[6 << 20:]), 1):
                r = s3.upload_part(UploadId=up, PartNumber=n, Body=piece, ChecksumAlgorithm=a, **at)
                parts.append({"PartNumber": n, "ETag": r["ETag"], field: r[field]})
            assert s3.list_parts(UploadId=up, **at)["Parts"][1][field] == parts[1][field]
            done = dict(UploadId=up, **at)
            wrong = [parts[0], dict(parts[1], **{field: parts[0][field]})]
            expect("InvalidPart", s3.complete_multipart_upload,
                   MultipartUpload={"Parts": wrong}, **done)
            if kind == "FULL_OBJECT":
                whole = s3.put_object(Bucket="demo", Key="whole", Body=data, ChecksumAlgorithm=a)[field]
                s3.delete_object(Bucket="demo", Key="whole")
            else:
                h = {"CRC32": lambda b: zlib.crc32(b).to_bytes(4, "big"),
                     "SHA1": lambda b: hashlib.sha1(b).digest(),
                     "SHA256": lambda b: hashlib.sha256(b).digest()}.get(a)
                whole = h and base64.b64encode(h(b"".join(
                    base64.b64decode(p[field]) for p in parts))).decode() + "-2"
            r = s3.complete_multipart_upload(
                MultipartUpload={"Parts": parts}, **({field: whole} if whole else {}), **done)
            assert r["ChecksumType"] == kind and (not whole or r[field] == whole), (r, whole)
            got = s3.get_object(ChecksumMode="ENABLED", **at)
            assert got["Body"].read() == data and got[field] == r[field]
        s3.delete_object(**at)


def presigned(server):
    """URLs that carry their own signature, used without the SDK."""
    s3 = server.client(signature="s3v4")
    def fetch(method, url, body=None, headers={}):
        u = urllib.parse.urlsplit(url)
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
        c.request(method, u.path + "?" + u.query, body=body, headers=headers)
        r = c.getresponse()
        out = r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
        c.close()
        return out
    def url(operation, expires=60, **params):
        return s3.generate_presigned_url(
            operation, Params=dict(Bucket="demo", **params), ExpiresIn=expires)
    key = "signed 키+?"
    put = url("put_object", Key=key)
    assert "X-Amz-Signature=" in put
    assert fetch("PUT", put, b"by url")[0] == 200
    status, headers, body = fetch("GET", url("get_object", Key=key, ResponseContentType="a/b",
                                             ResponseContentDisposition='attachment; filename="x"'))
    assert (status, body, headers["content-type"]) == (200, b"by url", "a/b"), (status, body)
    assert headers["content-disposition"] == 'attachment; filename="x"'
    assert fetch("GET", url("get_object", Key=key, ResponseContentType="a\r\nx: y"))[0] == 400
    good = url("get_object", Key=key)
    assert fetch("HEAD", good)[0] == 403, "signed for another method"
    assert fetch("GET", good.replace("signed", "Signed"))[0] == 403
    assert fetch("GET", good + "&response-content-type=c%2Fd")[0] == 403
    assert fetch("GET", good, headers={"x-amz-checksum-mode": "ENABLED"})[0] == 403
    assert fetch("GET", good, headers={"Authorization": "AWS4-HMAC-SHA256 x"})[0] == 400
    assert fetch("GET", good, headers={"Range": "bytes=3-"})[2] == b"url"
    for expires in (0, -100, 604801):
        try:
            bad = url("get_object", expires, Key=key)
        except AssertionError:
            continue  # the CRT signer will not make such a URL
        assert fetch("GET", bad)[0] == 403, expires
    short = url("get_object", 1, Key=key)
    time.sleep(2.1)
    status, _, body = fetch("GET", short)
    assert status == 403 and b"expired" in body, body
    assert fetch("DELETE", url("delete_object", Key=key))[0] == 204
    assert fetch("GET", good)[0] == 404


def object_lock(s3):
    """Makes locked objects and returns what must still hold after a restart."""
    b = {"Bucket": "vault"}
    s3.create_bucket(ObjectLockEnabledForBucket=True, **b)
    assert s3.get_object_lock_configuration(**b)["ObjectLockConfiguration"] == {"ObjectLockEnabled": "Enabled"}
    assert s3.get_bucket_versioning(**b)["Status"] == "Enabled"
    expect("InvalidBucketState", s3.put_bucket_versioning,
           VersioningConfiguration={"Status": "Suspended"}, **b)
    expect("InvalidRequest", s3.put_object, Bucket="demo", Key="x", Body=b"x",
           ObjectLockLegalHoldStatus="ON")
    expect("404", s3.head_object, Bucket="demo", Key="x")
    # Short enough to wait out at the end.
    soon = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(seconds=15)
    later = soon + datetime.timedelta(days=30)
    strict = s3.put_object(Key="strict", Body=b"c", ObjectLockMode="COMPLIANCE",
                           ObjectLockRetainUntilDate=soon, **b)["VersionId"]
    rule = {"ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 2}}}
    s3.put_object_lock_configuration(ObjectLockConfiguration=rule, **b)
    assert s3.get_object_lock_configuration(**b)["ObjectLockConfiguration"] == rule
    soft = s3.put_object(Key="soft", Body=b"g", **b)["VersionId"]
    kept = s3.get_object_retention(Key="soft", **b)["Retention"]
    assert kept["Mode"] == "GOVERNANCE" and kept["RetainUntilDate"] > soon
    # A copy is locked by the destination, not by what its source had.
    copy = s3.copy_object(Key="copy", CopySource={"Key": "strict", **b}, **b)["VersionId"]
    assert s3.head_object(Key="copy", **b)["ObjectLockMode"] == "GOVERNANCE"
    s3.put_object_lock_configuration(ObjectLockConfiguration={"ObjectLockEnabled": "Enabled"}, **b)
    up = s3.create_multipart_upload(Key="held", ObjectLockLegalHoldStatus="ON", **b)["UploadId"]
    etag = s3.upload_part(Key="held", UploadId=up, PartNumber=1, Body=b"h", **b)["ETag"]
    held = s3.complete_multipart_upload(
        Key="held", UploadId=up, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]}, **b)["VersionId"]
    expect("NoSuchObjectLockConfiguration", s3.get_object_retention, Key="held", **b)
    expect("AccessDenied", s3.put_object_retention, Key="soft",
           Retention={"Mode": "GOVERNANCE", "RetainUntilDate": soon}, **b)
    s3.put_object_retention(Key="soft", Retention={"Mode": "GOVERNANCE", "RetainUntilDate": later}, **b)
    for bypass in (False, True):
        expect("AccessDenied", s3.put_object_retention, Key="strict", BypassGovernanceRetention=bypass,
               Retention={"Mode": "GOVERNANCE", "RetainUntilDate": later}, **b)
        expect("AccessDenied", s3.delete_object, Key="strict", VersionId=strict,
               BypassGovernanceRetention=bypass, **b)
        expect("AccessDenied", s3.delete_object, Key="held", VersionId=held,
               BypassGovernanceRetention=bypass, **b)
    return {"strict": strict, "soft": soft, "copy": copy, "held": held, "soon": soon, "later": later}


def unlock(s3, was):
    b = {"Bucket": "vault"}
    h = s3.head_object(Key="strict", **b)
    assert (h["ObjectLockMode"], h["ObjectLockRetainUntilDate"]) == ("COMPLIANCE", was["soon"])
    assert s3.get_object_retention(Key="soft", **b)["Retention"]["RetainUntilDate"] == was["later"]
    assert s3.get_object_legal_hold(Key="held", **b)["LegalHold"] == {"Status": "ON"}
    names = [{"Key": k, "VersionId": was[k]} for k in ("soft", "copy", "held")]
    r = s3.delete_objects(Delete={"Objects": names}, **b)
    assert sorted(e["Code"] for e in r["Errors"]) == ["AccessDenied"] * 3, r
    s3.put_object_legal_hold(Key="held", LegalHold={"Status": "OFF"}, **b)
    r = s3.delete_objects(Delete={"Objects": names}, BypassGovernanceRetention=True, **b)
    assert "Errors" not in r and len(r["Deleted"]) == 3, r
    expect("AccessDenied", s3.delete_object, Key="strict", VersionId=was["strict"], **b)
    left = (was["soon"] - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    time.sleep(max(0, left) + 1)
    s3.delete_object(Key="strict", VersionId=was["strict"], **b)
    s3.delete_bucket(**b)


def tagging(s3, server):
    """Tags on objects and versions; returns a check to make after a restart."""
    b = {"Bucket": "tagged"}
    s3.create_bucket(**b)

    def read(**k):
        return {t["Key"]: t["Value"] for t in s3.get_object_tagging(**b, **k)["TagSet"]}

    def put(tags, **k):
        s3.put_object_tagging(Tagging={"TagSet": [{"Key": n, "Value": v} for n, v in tags.items()]},
                              **b, **k)

    odd = {"a b": "c+d&e=f", "한글": "<&>\"'", "empty": ""}
    expect("NoSuchTagSet", s3.get_bucket_tagging, **b)
    many = [{"Key": "k%02d" % n, "Value": "v"} for n in range(50)]
    s3.put_bucket_tagging(Tagging={"TagSet": many}, **b)
    assert s3.get_bucket_tagging(**b)["TagSet"] == many
    expect("InvalidTag", s3.put_bucket_tagging,
           Tagging={"TagSet": many + [{"Key": "more", "Value": ""}]}, **b)
    s3.delete_bucket_tagging(**b)
    expect("NoSuchTagSet", s3.get_bucket_tagging, **b)
    kept = [{"Key": n, "Value": v} for n, v in sorted(odd.items())]
    s3.put_bucket_tagging(Tagging={"TagSet": kept}, **b)
    assert s3.get_bucket_tagging(**b)["TagSet"] == kept
    s3.put_object(Key="k", Body=b"x", Tagging=urllib.parse.urlencode(odd), **b)
    assert read(Key="k") == odd
    assert s3.head_object(Key="k", **b)["ResponseMetadata"]["HTTPHeaders"]["x-amz-tagging-count"] == "3"
    assert s3.get_object(Key="k", **b)["TagCount"] == 3
    put({"new": "1"}, Key="k")
    assert read(Key="k") == {"new": "1"}

    # A copy keeps the tags of its source unless told to replace them.
    source = {"Bucket": "tagged", "Key": "k"}
    s3.copy_object(Key="same", CopySource=source, **b)
    assert read(Key="same") == {"new": "1"}
    s3.copy_object(Key="own", CopySource=source, TaggingDirective="REPLACE", Tagging="o=2", **b)
    assert read(Key="own") == {"o": "2"}
    s3.copy_object(Key="k", CopySource=source, TaggingDirective="REPLACE", Tagging="self=3", **b)
    assert read(Key="k") == {"self": "3"}
    expect("InvalidArgument", s3.copy_object, Key="no", CopySource=source, Tagging="o=2", **b)

    up = s3.create_multipart_upload(Key="parts", Tagging="m=4", **b)["UploadId"]
    etag = s3.upload_part(Key="parts", UploadId=up, PartNumber=1, Body=b"p", **b)["ETag"]
    s3.complete_multipart_upload(Key="parts", UploadId=up, MultipartUpload={
        "Parts": [{"PartNumber": 1, "ETag": etag}]}, **b)
    assert read(Key="parts") == {"m": "4"}

    s3.delete_object_tagging(Key="same", **b)
    assert read(Key="same") == {}
    assert "TagCount" not in s3.get_object(Key="same", **b)
    expect("InvalidTag", put, tags={str(i): "" for i in range(11)}, Key="k")
    expect("InvalidTag", s3.put_object, Key="no", Body=b"x", Tagging="a=1&a=2", **b)
    expect("NoSuchKey", s3.get_object_tagging, Key="no", **b)

    s3.put_bucket_versioning(VersioningConfiguration={"Status": "Enabled"}, **b)
    first = s3.put_object(Key="v", Body=b"1", Tagging="n=1", **b)["VersionId"]
    second = s3.put_object(Key="v", Body=b"2", **b)["VersionId"]
    put({"n": "changed"}, Key="v", VersionId=first)
    assert read(Key="v") == {} and read(Key="v", VersionId=first) == {"n": "changed"}
    assert s3.get_object_tagging(Key="v", **b)["VersionId"] == second
    marker = s3.delete_object(Key="v", **b)["VersionId"]
    expect("MethodNotAllowed", s3.get_object_tagging, Key="v", VersionId=marker, **b)

    def after(s3):
        was = {"k": {"self": "3"}, "same": {}, "own": {"o": "2"}, "parts": {"m": "4"}}
        for key, tags in was.items():
            got = s3.get_object_tagging(Key=key, **b)["TagSet"]
            assert {t["Key"]: t["Value"] for t in got} == tags, (key, got)
        got = s3.get_object_tagging(Key="v", VersionId=first, **b)["TagSet"]
        assert got == [{"Key": "n", "Value": "changed"}]
        assert s3.get_bucket_tagging(**b)["TagSet"] == kept
        for page in s3.get_paginator("list_object_versions").paginate(**b):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Key=v["Key"], VersionId=v["VersionId"], **b)
        s3.delete_bucket(**b)

    return after


def scrub(binary, data, *options):
    r = subprocess.run([binary, "scrub", data, *options], capture_output=True, text=True)
    return r.returncode, r.stdout


def damage(binary, data):
    """Flipped bits on disk are reported, and never served as a good answer."""
    server = Server(binary, data)
    try:
        s3 = server.client()
        s3.create_bucket(Bucket="demo")
        s3.put_object(Bucket="demo", Key="small", Body=b"s" * 100)
        s3.put_object(Bucket="demo", Key="large", Body=b"l" * (3 * 1024 * 1024))
        assert scrub(binary, data)[0] == 2, "a scrub must refuse a directory in use"
        objects = os.path.join(data, "buckets", "demo", "objects")
        for key in ("small", "large"):
            with open(os.path.join(objects, hashlib.sha256(key.encode()).hexdigest()), "r+b") as f:
                f.seek(7)
                f.write(b"X")
        status, out = scrub(binary, data, "--live")
        assert status == 1 and "2 objects" in out and "2 damaged" in out, (status, out)
        expect("InternalError", s3.get_object, Bucket="demo", Key="small")
        try:
            s3.get_object(Bucket="demo", Key="large")["Body"].read()
        except Exception as e:
            print("damaged large object refused:", type(e).__name__)
        else:
            raise AssertionError("damaged data was served as complete")
    finally:
        server.stop()
    status, out = scrub(binary, data)
    assert status == 1 and "2 objects" in out and "2 damaged" in out, (status, out)


def lifecycle(binary):
    """Rules are applied by the running server, on a clock where a day is a second."""
    data = tempfile.mkdtemp(prefix="girnel-lifecycle-")
    server = Server(binary, data, "--test-lifecycle-day", "1")
    try:
        s3 = server.client()
        b = {"Bucket": "aging"}
        s3.create_bucket(**b)
        expect("NoSuchLifecycleConfiguration", s3.get_bucket_lifecycle_configuration, **b)
        rules = [
            {"ID": "logs", "Status": "Enabled", "Filter": {"Prefix": "logs/"},
             "Expiration": {"Days": 3}},
            {"ID": "parts", "Status": "Enabled", "Filter": {},
             "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}},
        ]
        s3.put_bucket_lifecycle_configuration(LifecycleConfiguration={"Rules": rules}, **b)
        assert s3.get_bucket_lifecycle_configuration(**b)["Rules"] == rules
        expect("NotImplemented", s3.put_bucket_lifecycle_configuration,
               LifecycleConfiguration={"Rules": [
                   {"ID": "t", "Status": "Enabled", "Filter": {},
                    "Transitions": [{"Days": 1, "StorageClass": "GLACIER"}]}]}, **b)
        assert 'rule-id="logs"' in s3.put_object(Key="logs/a", Body=b"x", **b)["Expiration"]
        assert "Expiration" not in s3.put_object(Key="kept", Body=b"x", **b)
        s3.create_multipart_upload(Key="left", **b)
        # The rules outlive the process.
        server.stop()
        server = Server(binary, data, "--test-lifecycle-day", "1")
        s3 = server.client()
        assert s3.get_bucket_lifecycle_configuration(**b)["Rules"] == rules

        def settled():
            keys = [o["Key"] for o in s3.list_objects_v2(**b).get("Contents", [])]
            return keys == ["kept"] and not s3.list_multipart_uploads(**b).get("Uploads")

        wait_for(settled)
        s3.delete_bucket_lifecycle(**b)
        expect("NoSuchLifecycleConfiguration", s3.get_bucket_lifecycle_configuration, **b)

        # By tags, as they are when the rules are applied.
        tagged = [{"ID": "tagged", "Status": "Enabled",
                   "Filter": {"Tag": {"Key": "class", "Value": "scratch"}},
                   "Expiration": {"Days": 1}}]
        s3.put_object(Key="born", Body=b"x", Tagging="class=scratch", **b)
        s3.put_object(Key="marked", Body=b"x", **b)
        s3.put_object_tagging(Key="marked", Tagging={"TagSet": [
            {"Key": "class", "Value": "scratch"}]}, **b)
        s3.put_object(Key="other", Body=b"x", Tagging="class=keep", **b)
        s3.put_bucket_lifecycle_configuration(LifecycleConfiguration={"Rules": tagged}, **b)
        assert s3.get_bucket_lifecycle_configuration(**b)["Rules"] == tagged
        wait_for(lambda: [o["Key"] for o in s3.list_objects_v2(**b)["Contents"]]
                 == ["kept", "other"])
        s3.delete_object(Key="other", **b)
        s3.delete_bucket_lifecycle(**b)

        # With versions: expiry hides, old versions go, and last the marker.
        s3.put_bucket_versioning(VersioningConfiguration={"Status": "Enabled"}, **b)
        s3.put_object(Key="kept", Body=b"newer", **b)
        s3.put_bucket_lifecycle_configuration(LifecycleConfiguration={"Rules": [
            {"ID": "all", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 1},
             "NoncurrentVersionExpiration": {"NoncurrentDays": 1}}]}, **b)

        def gone():
            r = s3.list_object_versions(**b)
            return "Versions" not in r and "DeleteMarkers" not in r

        wait_for(gone)
        s3.delete_bucket(**b)
        server.stop()
        assert scrub(binary, data)[0] == 0
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


def wait_for(done, seconds=15):
    end = time.time() + seconds
    while not done():
        assert time.time() < end, "waited %d s in vain" % seconds
        time.sleep(0.2)


def cors(server):
    """Rules for browsers; returns a check to make after a restart."""
    s3 = server.client()
    b = {"Bucket": "demo"}
    def send(method, path, **headers):
        c = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        c.request(method, path, headers={n.replace("_", "-"): v for n, v in headers.items()})
        r = c.getresponse()
        r.read()
        c.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}
    page = "https://app.example"
    ask = {"Origin": page, "Access_Control_Request_Method": "PUT"}
    expect("NoSuchCORSConfiguration", s3.get_bucket_cors, **b)
    assert send("OPTIONS", "/demo/k", **ask)[0] == 403
    assert send("OPTIONS", "/no-bucket/k", **ask)[0] == 403
    assert send("OPTIONS", "/demo/k", Origin=page)[0] == 400
    rules = [{"ID": "app", "AllowedOrigins": ["https://*.example"], "AllowedMethods": ["PUT", "HEAD"],
              "AllowedHeaders": ["content-*", "X-Amz-Date"], "ExposeHeaders": ["ETag"],
              "MaxAgeSeconds": 600},
             {"AllowedOrigins": ["*"], "AllowedMethods": ["GET"]}]
    s3.put_bucket_cors(CORSConfiguration={"CORSRules": rules}, **b)
    def check(s3):
        assert s3.get_bucket_cors(Bucket="demo")["CORSRules"] == rules
    check(s3)
    status, h = send("OPTIONS", "/demo/k", Access_Control_Request_Headers="Content-Type, x-amz-date", **ask)
    assert status == 200, status
    assert h["access-control-allow-origin"] == page and h["access-control-allow-credentials"] == "true"
    assert h["access-control-allow-methods"] == "PUT, HEAD"
    assert h["access-control-allow-headers"] == "content-type, x-amz-date"
    assert h["access-control-max-age"] == "600" and h["access-control-expose-headers"] == "ETag"
    assert send("OPTIONS", "/demo/k", Access_Control_Request_Headers="authorization", **ask)[0] == 403
    assert send("OPTIONS", "/demo", Origin="http://app.example", Access_Control_Request_Method="PUT")[0] == 403
    status, h = send("OPTIONS", "/demo", Origin="null", Access_Control_Request_Method="GET")
    assert (status, h["access-control-allow-origin"]) == (200, "*")
    assert "access-control-allow-credentials" not in h
    # The rules grant no access: an unsigned request is refused, readably.
    status, h = send("GET", "/demo/a", Origin=page)
    assert (status, h["access-control-allow-origin"]) == (403, "*")
    status, h = send("PUT", "/demo/a", Origin=page, Content_Length="0")
    assert (status, h["access-control-allow-origin"]) == (403, page)
    assert "access-control-allow-origin" not in send("DELETE", "/demo/a", Origin=page)[1]
    assert "access-control-allow-origin" not in send("GET", "/demo/a")[1]
    # A signed request from a page, as through a presigned URL.
    url = urllib.parse.urlsplit(server.client(signature="s3v4").generate_presigned_url(
        "get_object", Params={"Bucket": "demo", "Key": "a"}, ExpiresIn=60))
    status, h = send("GET", url.path + "?" + url.query, Origin=page)
    assert (status, h["access-control-allow-origin"]) == (200, "*")
    expect("InvalidRequest", s3.put_bucket_cors, CORSConfiguration={
        "CORSRules": [{"AllowedOrigins": ["*"], "AllowedMethods": ["PATCH"]}]}, **b)
    check(s3)
    s3.put_bucket_cors(CORSConfiguration={"CORSRules": rules[1:]}, **b)
    s3.delete_bucket_cors(**b)
    expect("NoSuchCORSConfiguration", s3.get_bucket_cors, **b)
    s3.put_bucket_cors(CORSConfiguration={"CORSRules": rules}, **b)
    return check


def form_post(server, url, fields, content, filename="f.bin", origin=None):
    """What a browser sends for a form with these fields and a file."""
    boundary = "----girnel" + os.urandom(8).hex()
    body = b""
    for name, value in fields.items():
        body += ('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n'
                 % (boundary, name)).encode() + value.encode() + b"\r\n"
    body += ('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
             "Content-Type: application/x-other\r\n\r\n" % (boundary, filename)).encode()
    body += content + ("\r\n--%s\r\nContent-Disposition: form-data; name=\"submit\"\r\n"
                       "\r\nUpload\r\n--%s--\r\n" % (boundary, boundary)).encode()
    headers = {"Content-Type": "multipart/form-data; boundary=" + boundary}
    if origin:
        headers["Origin"] = origin
    c = http.client.HTTPConnection("127.0.0.1", server.port, timeout=30)
    c.request("POST", urllib.parse.urlsplit(url).path, body=body, headers=headers)
    r = c.getresponse()
    text = r.read()
    c.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, text


def forms(server):
    """Uploads by an HTML form, as the SDK signs them."""
    s3 = server.client(signature="s3v4")
    s3.create_bucket(Bucket="forms")
    def signed(key, fields=None, conditions=None, seconds=60):
        return s3.generate_presigned_post("forms", key, Fields=fields, Conditions=conditions,
                                          ExpiresIn=seconds)
    def refused(status, code, p, content=b"x", **fields):
        got, _, text = form_post(server, p["url"], {**p["fields"], **fields}, content)
        assert got == status and ("<Code>%s</Code>" % code).encode() in text, (got, text)
    def nothing():
        assert "Contents" not in s3.list_objects_v2(Bucket="forms")

    data = os.urandom(3 * 1024 * 1024) + b"\r\n--"
    p = signed("up/${filename}", {"Content-Type": "image/png", "x-amz-meta-who": "me"},
               [{"Content-Type": "image/png"}, {"x-amz-meta-who": "me"},
                ["content-length-range", 1, len(data)]])
    refused(400, "EntityTooLarge", p, data + b"x")
    refused(400, "EntityTooSmall", p, b"")
    refused(403, "AccessDenied", p, **{"Content-Type": "text/html"})
    refused(403, "AccessDenied", p, **{"x-amz-meta-more": "1"})
    refused(403, "AccessDenied", p, key="elsewhere")
    refused(403, "SignatureDoesNotMatch", p, **{"x-amz-signature": "0" * 64})
    refused(403, "AccessDenied", signed("k", seconds=-5))
    refused(403, "AccessDenied", {"url": p["url"], "fields": {"key": "k"}})
    refused(403, "AccessDenied", {"url": p["url"] + "x", "fields": p["fields"]})
    nothing()
    status, h, text = form_post(server, p["url"], p["fields"], data, "dir\\photo.png")
    assert (status, text) == (204, b""), (status, text)
    assert h["etag"] == '"%s"' % hashlib.md5(data).hexdigest()
    g = s3.get_object(Bucket="forms", Key="up/photo.png")
    assert g["Body"].read() == data
    assert g["ContentType"] == "image/png" and g["Metadata"] == {"who": "me"}

    p = signed("k", {"success_action_status": "201"}, [{"success_action_status": "201"}])
    status, h, text = form_post(server, p["url"], p["fields"], b"made")
    assert status == 201 and b"<Key>k</Key>" in text and b"<Bucket>forms</Bucket>" in text, text
    to = "https://app.example/done?a=1"
    p = signed("r", {"success_action_redirect": to}, [["starts-with", "$success_action_redirect", "https://app.example/"]])
    status, h, _ = form_post(server, p["url"], p["fields"], b"sent")
    assert status == 303 and h["location"].startswith(to + "&bucket=forms&key=r&etag=%22"), h
    crc = base64.b64encode(zlib.crc32(b"summed").to_bytes(4, "big")).decode()
    p = signed("c", {"x-amz-checksum-crc32": crc}, [{"x-amz-checksum-crc32": crc}])
    refused(400, "BadDigest", p, b"other")
    expect("404", s3.head_object, Bucket="forms", Key="c")
    assert form_post(server, p["url"], p["fields"], b"summed")[0] == 204
    tags = "<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>"
    p = signed("t", {"tagging": tags}, [["eq", "$tagging", tags]])
    assert form_post(server, p["url"], p["fields"], b"tagged")[0] == 204
    assert s3.get_object_tagging(Bucket="forms", Key="t")["TagSet"] == [{"Key": "a", "Value": "b"}]

    s3.put_bucket_cors(Bucket="forms", CORSConfiguration={"CORSRules": [
        {"AllowedOrigins": ["*"], "AllowedMethods": ["POST"]}]})
    p = signed("o")
    status, h, _ = form_post(server, p["url"], p["fields"], b"x", origin="https://app.example")
    assert (status, h["access-control-allow-origin"]) == (204, "*")

    # A form cut off in the middle of its file stores nothing.
    p = signed("cut")
    body = b'--b\r\n'
    for name, value in p["fields"].items():
        body += ('Content-Disposition: form-data; name="%s"\r\n\r\n%s\r\n--b\r\n' % (name, value)).encode()
    body += b'Content-Disposition: form-data; name="file"; filename="f"\r\n\r\nabc'
    head = ("POST /forms HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\n"
            "Content-Length: %d\r\n\r\n" % (len(body) + 100)).encode()
    with socket.create_connection(("127.0.0.1", server.port)) as raw:
        raw.sendall(head + body)
    expect("404", s3.head_object, Bucket="forms", Key="cut")

    listed = [o["Key"] for o in s3.list_objects_v2(Bucket="forms")["Contents"]]
    assert listed == ["c", "k", "o", "r", "t", "up/photo.png"], listed
    s3.delete_objects(Bucket="forms", Delete={"Objects": [{"Key": k} for k in listed]})
    s3.delete_bucket(Bucket="forms")


def main():
    binary = os.path.abspath(sys.argv[1])
    data = tempfile.mkdtemp(prefix="girnel-sdk-")
    server = Server(binary, data)
    try:
        s3 = server.client()
        s3.create_bucket(Bucket="demo")
        s3.create_bucket(Bucket="demo")
        expect("InvalidBucketName", s3.create_bucket, Bucket="no_such")
        assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["demo"]
        s3.head_bucket(Bucket="demo")

        keys = ["a", "a/b", "a/", "sp ace+plus", "q?x=1&y#z", "한글/키", "..", "./x", "%41", "x" * 1024]
        for k in keys:
            body = ("data of " + k).encode()
            r = s3.put_object(Bucket="demo", Key=k, Body=body, Metadata={"who": "me"},
                              ContentType="text/plain")
            assert r["ETag"] == '"%s"' % hashlib.md5(body).hexdigest()
            h = s3.head_object(Bucket="demo", Key=k)
            assert h["ContentLength"] == len(body) and h["Metadata"] == {"who": "me"}, h
            g = s3.get_object(Bucket="demo", Key=k)
            assert g["Body"].read() == body and g["ContentType"] == "text/plain"
        listed = [o["Key"] for o in s3.list_objects_v2(Bucket="demo")["Contents"]]
        assert listed == sorted(keys, key=lambda k: k.encode()), listed
        paged, args = [], {"Bucket": "demo", "MaxKeys": 3}
        while True:
            page = s3.list_objects_v2(**args)
            paged += [o["Key"] for o in page["Contents"]]
            if not page["IsTruncated"]:
                break
            args["ContinuationToken"] = page["NextContinuationToken"]
        assert paged == listed
        assert [v["Key"] for v in s3.list_object_versions(Bucket="demo")["Versions"]] == listed

        big = os.urandom(20 * 1024 * 1024 + 7)
        s3.put_object(Bucket="demo", Key="big", Body=io.BytesIO(big))
        assert s3.get_object(Bucket="demo", Key="big")["Body"].read() == big
        s3.put_object(Bucket="demo", Key="empty", Body=b"")
        assert s3.get_object(Bucket="demo", Key="empty")["Body"].read() == b""
        early_answers(s3)
        refusal_during_upload(server)
        unreadable_header(server)

        expect("NoSuchKey", s3.get_object, Bucket="demo", Key="nothing")
        expect("404", s3.head_object, Bucket="demo", Key="nothing")
        expect("NoSuchBucket", s3.put_object, Bucket="other", Key="k", Body=b"x")
        expect("BadDigest", s3.put_object, Bucket="demo", Key="a", Body=b"x",
               ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        expect("SignatureDoesNotMatch", server.client("wrong").list_buckets)
        # Unimplemented features must fail loudly and change nothing.
        expect("NotImplemented", s3.put_object_acl, Bucket="demo", Key="a", ACL="public-read")
        expect("PreconditionFailed", s3.copy_object, Bucket="demo", Key="c", CopySource="demo/a",
               CopySourceIfMatch="x")
        expect("404", s3.head_object, Bucket="demo", Key="c")
        tag = s3.head_object(Bucket="demo", Key="a")["ETag"]
        s3.get_object(Bucket="demo", Key="a", IfMatch=tag)["Body"].close()
        expect("PreconditionFailed", s3.get_object, Bucket="demo", Key="a", IfMatch='"x"')
        expect("304", s3.get_object, Bucket="demo", Key="a", IfNoneMatch=tag)
        expect("NotImplemented", s3.put_bucket_versioning, Bucket="demo",
               VersioningConfiguration={"Status": "Enabled", "MFADelete": "Enabled"})
        assert s3.get_object(Bucket="demo", Key="a")["Body"].read() == b"data of a"

        delimited(s3)
        ranges(s3, big)
        copies(s3)
        multipart(s3, server)
        conditions(s3)
        checksums(s3)
        presigned(server)
        versioning(s3)
        locked = object_lock(s3)
        tagged = tagging(s3, server)
        shared = cors(server)
        forms(server)

        c = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        c.request("PUT", "/demo/anon", body=b"x")
        assert c.getresponse().status == 403
        c.close()

        # An upload cut off in the middle leaves nothing behind.
        with socket.create_connection(("127.0.0.1", server.port)) as raw:
            raw.sendall(b"PUT /demo/cut HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc")
        expect("404", s3.head_object, Bucket="demo", Key="cut")

        # Kill without warning; every acknowledged object and part is still there.
        up = s3.create_multipart_upload(Bucket="demo", Key="later")["UploadId"]
        etag = s3.upload_part(Bucket="demo", Key="later", UploadId=up, PartNumber=1,
                              Body=b"kept")["ETag"]
        server.stop()
        server = Server(binary, data)
        s3 = server.client()
        unlock(s3, locked)
        tagged(s3)
        shared(s3)
        assert s3.get_object(Bucket="demo", Key="big")["Body"].read() == big
        everything = [o["Key"] for o in s3.list_objects(Bucket="demo")["Contents"]]
        assert sorted(everything) == sorted(keys + ["big", "empty"])
        s3.complete_multipart_upload(
            Bucket="demo", Key="later", UploadId=up,
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
        assert s3.get_object(Bucket="demo", Key="later")["Body"].read() == b"kept"
        s3.delete_object(Bucket="demo", Key="later")
        expect("BucketNotEmpty", s3.delete_bucket, Bucket="demo")
        r = s3.delete_objects(Bucket="demo", Delete={"Objects": [{"Key": k} for k in everything]})
        assert len(r["Deleted"]) == len(everything) and "Errors" not in r
        s3.delete_object(Bucket="demo", Key="never-there")
        s3.delete_bucket(Bucket="demo")
        assert s3.list_buckets()["Buckets"] == []
        assert os.listdir(os.path.join(data, "tmp")) == []
        server.stop()
        assert scrub(binary, data)[0] == 0
        damage(binary, data)
        lifecycle(binary)
        print("sdk test: ok")
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
