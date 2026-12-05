#!/usr/bin/env python3
"""Runs a girnel server under a low limit on open files and crowds it.

usage: open-files-test.py PATH-TO-GIRNEL      (needs boto3)

First with only the soft limit at 256, the default of macOS: the server must
raise it, and answer at once while 245 connections are held open. Then with the
hard limit at 256 too: it must serve fewer connections, keep the others waiting,
and never run out of files, while many clients work at once.
"""
import concurrent.futures, os, resource, shutil, socket, subprocess, sys, tempfile, time

import boto3
from botocore.config import Config

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
LOW = 256
PART = 5 << 20


class Server:
    def __init__(self, binary, data, hard_too):
        def limit():
            hard = LOW if hard_too else resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            resource.setrlimit(resource.RLIMIT_NOFILE, (LOW, hard))

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV,
            stdout=self.log, stderr=self.log, preexec_fn=limit)
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        raise SystemExit("server did not start: " + self.said())

    def client(self):
        return boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                          connect_timeout=10, read_timeout=120, proxies={}))

    def crowd(self, n):
        return [socket.create_connection(("127.0.0.1", self.port)) for _ in range(n)]

    def said(self):
        self.log.seek(0)
        return self.log.read().decode(errors="replace")[-4000:]

    def stop(self):
        self.process.kill()
        self.process.wait()


def work(server, i):
    """A put, a get, and a multipart upload, which has the most files open."""
    s3, key = server.client(), "k%d" % i
    body = bytes([i % 256]) * 200_000
    s3.put_object(Bucket="crowd", Key=key, Body=body)
    assert s3.get_object(Bucket="crowd", Key=key)["Body"].read() == body
    if i % 8 == 0:
        which = {"Bucket": "crowd", "Key": key + "-parts"}
        which["UploadId"] = s3.create_multipart_upload(**which)["UploadId"]
        tag = s3.upload_part(PartNumber=1, Body=b"p" * PART, **which)["ETag"]
        s3.complete_multipart_upload(
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]}, **which)
    s3.close()


def run(binary, data, hard_too):
    server = Server(binary, data, hard_too)
    try:
        if not hard_too:
            server.client().create_bucket(Bucket="crowd")
            held = server.crowd(245)
            time.sleep(1)
            began = time.time()
            work(server, 0)
            assert time.time() - began < 20, "had to wait for a place"
            assert "may be open" not in server.said(), server.said()
        else:
            assert "at most 48 connections" in server.said(), server.said()
            # More than are served at once, but few enough for the queue of
            # connections waiting to be accepted (128 on macOS). They are let
            # in as places come free, when the server gives up on them.
            held = server.crowd(100)
            work(server, 0)
            with concurrent.futures.ThreadPoolExecutor(100) as pool:
                list(pool.map(lambda i: work(server, i), range(200)))
        for s in held:
            s.close()
        said = server.said()
        assert "Too many open files" not in said and "panic" not in said, said
        assert server.process.poll() is None, said
    except BaseException:
        print(server.said(), file=sys.stderr)
        raise
    finally:
        server.stop()


def main():
    binary = os.path.abspath(sys.argv[1])
    data = tempfile.mkdtemp(prefix="girnel-files-")
    try:
        for hard_too in (False, True):
            began = time.time()
            run(binary, data, hard_too)
            print("ok: %s limit of %d (%.0f s)"
                  % ("hard" if hard_too else "soft", LOW, time.time() - began))
        subprocess.run([binary, "scrub", data], check=True)
    finally:
        shutil.rmtree(data)


if __name__ == "__main__":
    main()
