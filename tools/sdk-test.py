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

        expect("NoSuchKey", s3.get_object, Bucket="demo", Key="nothing")
        expect("404", s3.head_object, Bucket="demo", Key="nothing")
        expect("NoSuchBucket", s3.put_object, Bucket="other", Key="k", Body=b"x")
        expect("BadDigest", s3.put_object, Bucket="demo", Key="a", Body=b"x",
               ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        expect("SignatureDoesNotMatch", server.client("wrong").list_buckets)
        # Unimplemented features must fail loudly and change nothing.
        expect("NotImplemented", s3.put_object, Bucket="demo", Key="a", Body=b"x", IfNoneMatch="*")
        expect("NotImplemented", s3.get_object, Bucket="demo", Key="a", Range="bytes=0-1")
        expect("NotImplemented", s3.put_object_acl, Bucket="demo", Key="a", ACL="public-read")
        expect("NotImplemented", s3.create_multipart_upload, Bucket="demo", Key="a")
        expect("NotImplemented", s3.copy_object, Bucket="demo", Key="c", CopySource="demo/a")
        expect("NotImplemented", s3.put_bucket_versioning, Bucket="demo",
               VersioningConfiguration={"Status": "Enabled"})
        assert s3.get_object(Bucket="demo", Key="a")["Body"].read() == b"data of a"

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

        # Kill without warning; every acknowledged object is still there.
        server.stop()
        server = Server(binary, data)
        s3 = server.client()
        assert s3.get_object(Bucket="demo", Key="big")["Body"].read() == big
        everything = [o["Key"] for o in s3.list_objects(Bucket="demo")["Contents"]]
        assert sorted(everything) == sorted(keys + ["big", "empty"])
        expect("BucketNotEmpty", s3.delete_bucket, Bucket="demo")
        r = s3.delete_objects(Bucket="demo", Delete={"Objects": [{"Key": k} for k in everything]})
        assert len(r["Deleted"]) == len(everything) and "Errors" not in r
        s3.delete_object(Bucket="demo", Key="never-there")
        s3.delete_bucket(Bucket="demo")
        assert s3.list_buckets()["Buckets"] == []
        assert os.listdir(os.path.join(data, "tmp")) == []
        print("sdk test: ok")
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
