#!/usr/bin/env python3
"""Makes one flush to disk of a girnel server fail and checks what follows.

usage: flush-failure-test.py PATH-TO-GIRNEL      (needs boto3)

For each of the first few flushes a PUT makes, and again for a deletion: the
request that meets the failure gets an error; every later change is refused,
though later flushes would succeed; lifecycle rules remove nothing; reading
goes on; and after a restart the server takes changes again, what was there is
there, and a scrub finds nothing damaged.
"""
import shutil, socket, subprocess, sys, tempfile, time, os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
DAY = 3


class Server:
    def __init__(self, binary, data, *options):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % port, *options], env=ENV,
            stdout=self.log, stderr=self.log)
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        if self.process.poll() is not None:
            raise SystemExit("server did not start: " + self.said())
        self.s3 = boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                          connect_timeout=2, read_timeout=30, proxies={}))

    def said(self):
        self.log.seek(0)
        return self.log.read().decode(errors="replace")[-4000:]

    def stop(self):
        self.process.kill()
        self.process.wait()


def refused(call, **arguments):
    try:
        call(**arguments)
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 500, e.response
        return
    raise AssertionError("succeeded after a failed flush: %s %r" % (call.__name__, arguments))


def keys(s3):
    return [o["Key"] for o in s3.list_objects_v2(Bucket="bkt").get("Contents", [])]


def body(s3, key):
    return s3.get_object(Bucket="bkt", Key=key)["Body"].read()


def scrub(binary, data, *options):
    done = subprocess.run([binary, "scrub", data, *options], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr


def run(binary, failing, successes, expiring):
    data = tempfile.mkdtemp(prefix="girnel-flush-")
    server = None
    try:
        server = Server(binary, data)
        s3 = server.s3
        s3.create_bucket(Bucket="bkt")
        s3.put_object(Bucket="bkt", Key="kept", Body=b"kept")
        s3.put_object(Bucket="bkt", Key="old/one", Body=b"old")
        s3.put_bucket_tagging(Bucket="bkt", Tagging={"TagSet": [{"Key": "a", "Value": "b"}]})
        if expiring:
            s3.put_bucket_lifecycle_configuration(Bucket="bkt", LifecycleConfiguration={
                "Rules": [{"ID": "r", "Status": "Enabled", "Filter": {"Prefix": "old/"},
                           "Expiration": {"Days": 1}}]})
        server.stop()

        options = ["--test-fail-flush", str(successes)]
        if expiring:
            # Rules are first applied after a tenth of a day, and the object is
            # due only after a day or more: by then the flush has failed.
            options += ["--test-lifecycle-day", str(DAY)]
            server = Server(binary, data, *options)
        else:
            server = Server(binary, data, *options)
        s3 = server.s3
        if failing == "put":
            refused(s3.put_object, Bucket="bkt", Key="new", Body=b"new")
        else:
            refused(s3.delete_object, Bucket="bkt", Key="kept")
        present = keys(s3)

        refused(s3.put_object, Bucket="bkt", Key="later", Body=b"later")
        refused(s3.delete_object, Bucket="bkt", Key="old/one")
        refused(s3.delete_objects, Bucket="bkt", Delete={"Objects": [{"Key": "old/one"}]})
        refused(s3.delete_bucket_tagging, Bucket="bkt")
        refused(s3.create_bucket, Bucket="other")
        refused(s3.create_multipart_upload, Bucket="bkt", Key="parts")
        if expiring:
            time.sleep(3 * DAY)
        assert keys(s3) == present, (keys(s3), present)
        assert body(s3, "old/one") == b"old"
        assert s3.get_bucket_tagging(Bucket="bkt")["TagSet"]
        scrub(binary, data, "--live")
        server.stop()

        scrub(binary, data)
        server = Server(binary, data)
        s3 = server.s3
        assert keys(s3) == present, (keys(s3), present)
        assert body(s3, "old/one") == b"old"
        if failing == "put":
            assert body(s3, "kept") == b"kept"
            if "new" in present:
                assert body(s3, "new") == b"new"
        s3.put_object(Bucket="bkt", Key="after", Body=b"after")
        assert body(s3, "after") == b"after"
        return present
    except BaseException:
        if server:
            print(server.said(), file=sys.stderr)
        raise
    finally:
        if server:
            server.stop()
        shutil.rmtree(data, ignore_errors=True)


def main():
    binary = os.path.abspath(sys.argv[1])
    # A PUT flushes its file, then the directory it was renamed into; a
    # deletion flushes only the directory, after the file is gone.
    for failing, successes in (("put", 0), ("put", 1), ("delete", 0)):
        present = run(binary, failing, successes, expiring=False)
        print("%s, flush %d fails: left %s" % (failing, successes + 1, present))
    present = run(binary, "put", 0, expiring=True)
    assert "old/one" in present
    print("lifecycle rules removed nothing after a failed flush")
    print("ok")


if __name__ == "__main__":
    main()
