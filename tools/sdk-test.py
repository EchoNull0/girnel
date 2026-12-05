#!/usr/bin/env python3
"""End-to-end test of a girnel binary with the AWS SDK for Python.

usage: sdk-test.py PATH-TO-GIRNEL      (needs boto3)
"""
import hashlib, http.client, io, os, shutil, socket, subprocess, sys, tempfile, time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, binary, data):
        self.port = free_port()
        self.proc = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV)
        for _ in range(200):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        self.stop()
        raise SystemExit("server did not start")

    def client(self, secret="testsecret"):
        return boto3.client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key=secret,
            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1},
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


def scrub(binary, data):
    r = subprocess.run([binary, "scrub", data], capture_output=True, text=True)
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

        expect("NoSuchKey", s3.get_object, Bucket="demo", Key="nothing")
        expect("404", s3.head_object, Bucket="demo", Key="nothing")
        expect("NoSuchBucket", s3.put_object, Bucket="other", Key="k", Body=b"x")
        expect("BadDigest", s3.put_object, Bucket="demo", Key="a", Body=b"x",
               ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        expect("SignatureDoesNotMatch", server.client("wrong").list_buckets)
        # Unimplemented features must fail loudly and change nothing.
        expect("NotImplemented", s3.put_object, Bucket="demo", Key="a", Body=b"x", IfNoneMatch="*")
        expect("NotImplemented", s3.put_object_acl, Bucket="demo", Key="a", ACL="public-read")
        expect("PreconditionFailed", s3.copy_object, Bucket="demo", Key="c", CopySource="demo/a",
               CopySourceIfMatch="x")
        expect("404", s3.head_object, Bucket="demo", Key="c")
        tag = s3.head_object(Bucket="demo", Key="a")["ETag"]
        s3.get_object(Bucket="demo", Key="a", IfMatch=tag)["Body"].close()
        expect("PreconditionFailed", s3.get_object, Bucket="demo", Key="a", IfMatch='"x"')
        expect("304", s3.get_object, Bucket="demo", Key="a", IfNoneMatch=tag)
        expect("NotImplemented", s3.put_bucket_versioning, Bucket="demo",
               VersioningConfiguration={"Status": "Enabled"})
        assert s3.get_object(Bucket="demo", Key="a")["Body"].read() == b"data of a"

        delimited(s3)
        ranges(s3, big)
        copies(s3)
        multipart(s3, server)

        c = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        c.request("PUT", "/demo/anon", body=b"x")
        assert c.getresponse().status == 403
        c.close()

        # An upload cut off in the middle leaves nothing behind.
        url = s3.generate_presigned_url("put_object", Params={"Bucket": "demo", "Key": "p"})
        assert "X-Amz-" in url or "Signature" in url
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
        print("sdk test: ok")
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
