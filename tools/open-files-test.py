#!/usr/bin/env python3
"""Runs a girnel server under a low limit on open files and crowds it.

usage: open-files-test.py PATH-TO-GIRNEL      (needs boto3)

First with only the soft limit at 256, the default of macOS: the server must
raise it, and answer at once while 245 connections are held open. Then with the
hard limit at 256 too: it must serve fewer connections, keep the others waiting,
and never run out of files, while many clients work at once. Last, with every
place taken, by idle connections and by some in the middle of a request: a new
client must soon get a place, at the cost of an idle one only. And with the rest
of the places taken by clients without the key, which leave answers unread, stall
in a refused upload, or ask again before they count as idle: a new client must
soon get a place, and those in the middle of a signed request keep theirs.
"""
import concurrent.futures, os, resource, shutil, socket, subprocess, sys, tempfile, threading
import time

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

    def client(self, **more):
        return boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                          connect_timeout=10, read_timeout=120, proxies={}, **more))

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


def head(server, s3, method, key, extra=""):
    """The head of a request signed in its query, to be sent over a bare socket."""
    url = s3.generate_presigned_url(
        method + "_object", Params={"Bucket": "crowd", "Key": key}, ExpiresIn=600)
    target = url.split(str(server.port), 1)[1]
    return ("%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%s\r\n"
            % (method.upper(), target, server.port, extra)).encode()


def answer(s):
    """Reads one answer: its status line and body."""
    data = b""
    while b"\r\n\r\n" not in data:
        piece = s.recv(65536)
        assert piece, "closed before the answer: %r" % data
        data += piece
    top, body = data.split(b"\r\n\r\n", 1)
    length = [int(l.split(b":")[1]) for l in top.lower().split(b"\r\n")
              if l.startswith(b"content-length:")]
    while length and len(body) < length[0]:
        piece = s.recv(65536)
        assert piece, "closed after %d of %d bytes" % (len(body), length[0])
        body += piece
    return top.split(b"\r\n")[0], body


def full(binary, data):
    server = Server(binary, data, False)
    try:
        s3 = server.client(signature_version="s3v4")
        big = os.urandom(16 << 20)
        s3.put_object(Bucket="crowd", Key="big", Body=big)
        half = os.urandom(100_000)
        # Oldest first, so that the busy ones are the first that would go if
        # they were taken for idle.
        uploads, downloads = server.crowd(8), server.crowd(8)
        for i, s in enumerate(uploads):
            s.sendall(head(server, s3, "put", "slow%d" % i, "Content-Length: 200000\r\n") + half)
        for s in downloads:
            s.sendall(head(server, s3, "get", "big"))
        # The rest: some that never say anything, some kept alive after an
        # answer, some that stop in the middle of their headers.
        idle = server.crowd(240)
        for s in idle[:80]:
            s.sendall(head(server, s3, "get", "k0"))
            r = answer(s); assert r[0].endswith(b"200 OK"), r
        for s in idle[80:160]:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
        time.sleep(1)
        # One after another, each taking a place for itself.
        newcomers = []
        for _ in range(10):
            began = time.time()
            s = server.crowd(1)[0]
            s.settimeout(60)
            s.sendall(head(server, s3, "get", "k0"))
            r = answer(s); assert r[0].endswith(b"200 OK"), r
            assert time.time() - began < 15, "had to wait for a place"
            newcomers.append(s)
        for i, s in enumerate(uploads):
            s.sendall(half)
            assert answer(s)[0].endswith(b"200 OK"), i
            got = s3.get_object(Bucket="crowd", Key="slow%d" % i)["Body"].read()
            assert got == half + half
        for s in downloads:
            status, body = answer(s)
            assert status.endswith(b"200 OK") and body == big
        for s in uploads + downloads + idle + newcomers:
            s.close()
        assert "panic" not in server.said(), server.said()
    except BaseException:
        print(server.said(), file=sys.stderr)
        raise
    finally:
        server.stop()


def strangers(binary, data):
    server = Server(binary, data, True)  # 48 places
    done = threading.Event()
    try:
        s3 = server.client(signature_version="s3v4")
        big = os.urandom(16 << 20)
        s3.put_object(Bucket="crowd", Key="big", Body=big)
        s3.put_object(Bucket="crowd", Key="small", Body=b"small")
        half = os.urandom(100_000)
        # With the one the client above keeps, if it still does, at most 17.
        uploads, downloads = server.crowd(8), server.crowd(8)
        for i, s in enumerate(uploads):
            s.sendall(head(server, s3, "put", "kept%d" % i, "Content-Length: 200000\r\n") + half)
        for s in downloads:
            s.sendall(head(server, s3, "get", "big"))
        ask = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        # Ask without end and never read, until the server cannot write.
        unread = server.crowd(16)
        for s in unread:
            s.setblocking(False)
        # Ask again each two seconds, and read the answer.
        chatty = server.crowd(8)

        def pester():
            rest = {s: ask * 1000 for s in unread}
            asked = 0
            while not done.is_set():
                for s in unread:
                    try:
                        rest[s] = rest[s][s.send(rest[s]):] or ask * 1000
                    except OSError:
                        pass
                if time.time() - asked > 2:
                    asked = time.time()
                    for s in chatty:
                        try:
                            s.sendall(ask)
                            answer(s)
                        except (OSError, AssertionError):
                            pass
                time.sleep(0.05)

        pesterer = threading.Thread(target=pester)
        pesterer.start()
        time.sleep(8)
        # Uploads that are refused and then stall.
        refused = server.crowd(8)
        for s in refused:
            s.sendall(b"PUT /crowd/no HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nx")
            assert b"403" in answer(s)[0]
        time.sleep(1)
        newcomers, waits = [], []
        for _ in range(20):
            began = time.time()
            s = server.crowd(1)[0]
            s.settimeout(400)
            s.sendall(head(server, s3, "get", "small"))
            r = answer(s); assert r[0].endswith(b"200 OK"), r
            waits.append(time.time() - began)
            assert waits[-1] < 15, "had to wait %.0f s for a place" % waits[-1]
            newcomers.append(s)
        done.set()
        pesterer.join()
        for i, s in enumerate(uploads):
            s.sendall(half)
            assert answer(s)[0].endswith(b"200 OK"), i
        for s in downloads:
            status, body = answer(s)
            assert status.endswith(b"200 OK") and body == big
        for s in uploads + downloads + unread + chatty + refused + newcomers:
            s.close()
        assert "panic" not in server.said(), server.said()
    except BaseException:
        print(server.said(), file=sys.stderr)
        raise
    finally:
        done.set()
        server.stop()


def main():
    binary = os.path.abspath(sys.argv[1])
    # The crowds below need more than the 256 that this script may get itself.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 2048:
        resource.setrlimit(resource.RLIMIT_NOFILE,
                           (2048 if hard == resource.RLIM_INFINITY else min(2048, hard), hard))
    data = tempfile.mkdtemp(prefix="girnel-files-")
    try:
        for hard_too in (False, True):
            began = time.time()
            run(binary, data, hard_too)
            print("ok: %s limit of %d (%.0f s)"
                  % ("hard" if hard_too else "soft", LOW, time.time() - began))
        began = time.time()
        full(binary, data)
        print("ok: every place taken (%.0f s)" % (time.time() - began))
        began = time.time()
        strangers(binary, data)
        print("ok: places taken without the key (%.0f s)" % (time.time() - began))
        subprocess.run([binary, "scrub", data], check=True)
    finally:
        shutil.rmtree(data)


if __name__ == "__main__":
    main()
