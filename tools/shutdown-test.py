#!/usr/bin/env python3
"""Stops a girnel server by signal while it works.

usage: shutdown-test.py PATH-TO-GIRNEL      (needs boto3)

With only idle connections the server must exit at once. With an upload and a
download in progress it must refuse new connections, close the idle one, let
both finish, and exit as soon as they have. An upload that stalls must not keep
it for longer than 30 seconds, and a second signal not at all. After each, the
data directory must open again, hold what was acknowledged, and scrub clean.
"""
import os, shutil, signal, socket, subprocess, sys, tempfile, time
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
BIG = bytes(range(256)) * (1 << 18)  # 64 MiB, more than the socket buffers take
SMALL = b"girnel" * 100_000


class Server:
    def __init__(self, binary, data):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV,
            stdout=self.log, stderr=self.log)
        for _ in range(400):
            if b"listening on" in self.said():
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        raise SystemExit("server did not start: %r" % self.said())

    def client(self):
        return boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                          retries={"total_max_attempts": 1}, proxies={}))

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=20)

    def request(self, method, key, length=None):
        """Sends the head of a presigned request on a connection of its own."""
        operation = {"PUT": "put_object", "GET": "get_object"}[method]
        url = urlsplit(self.client().generate_presigned_url(
            operation, Params={"Bucket": "stop", "Key": key}))
        head = "%s %s?%s HTTP/1.1\r\nHost: %s\r\n" % (method, url.path, url.query, url.netloc)
        if length is not None:
            head += "Content-Length: %d\r\n" % length
        s = self.connect()
        s.sendall((head + "\r\n").encode())
        return s

    def said(self):
        self.log.seek(0)
        return self.log.read()

    def signal(self, which):
        self.process.send_signal(which)

    def exited(self, within):
        """Waits for a clean exit and returns how long it took."""
        began = time.time()
        try:
            status = self.process.wait(timeout=within)
        except subprocess.TimeoutExpired:
            raise AssertionError("still running after %s s: %r" % (within, self.said()))
        assert status == 0, (status, self.said())
        return time.time() - began

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def answer(s):
    """Reads to the end of the connection; returns the head and the body."""
    got = bytearray()
    while True:
        piece = s.recv(1 << 20)
        if not piece:
            break
        got += piece
    head, _, body = bytes(got).partition(b"\r\n\r\n")
    return head, body


def closed(s):
    try:
        return s.recv(1) == b""
    except ConnectionResetError:
        return True


def idle(binary, data, which):
    server = Server(binary, data)
    try:
        s3 = server.client()
        s3.create_bucket(Bucket="stop")
        s3.put_object(Bucket="stop", Key="big", Body=BIG)
        silent = server.connect()
        half = server.connect()
        half.sendall(b"GET /stop HTTP/1.1\r\nHo")
        time.sleep(0.5)
        server.signal(which)
        took = server.exited(5)
        assert closed(silent) and closed(half)
        print("idle, %s: exit after %.2f s" % (which.name, took))
    finally:
        server.kill()


def busy(binary, data):
    server = Server(binary, data)
    try:
        quiet = server.connect()
        upload = server.request("PUT", "slow", len(SMALL))
        upload.sendall(SMALL[:1000])
        download = server.request("GET", "big")
        first = download.recv(1000)
        assert first.startswith(b"HTTP/1.1 200"), first[:100]
        time.sleep(0.5)
        server.signal(signal.SIGTERM)
        assert closed(quiet), "the idle connection stayed"
        try:
            server.connect().close()
            raise AssertionError("a new connection was taken while stopping")
        except ConnectionRefusedError:
            pass
        time.sleep(2)
        assert server.process.poll() is None, "did not wait: %r" % server.said()
        upload.sendall(SMALL[1000:])
        head, _ = answer(upload)
        assert head.startswith(b"HTTP/1.1 200"), head
        assert b"connection: close" in head.lower(), head
        assert server.process.poll() is None, "did not wait for the download"
        got = bytearray(first)
        while True:
            piece = download.recv(1 << 20)
            if not piece:
                break
            got += piece
        body = bytes(got).partition(b"\r\n\r\n")[2]
        assert body == BIG, (len(body), len(BIG))
        took = server.exited(5)
        print("busy: upload %d and download %d bytes finished, exit %.2f s later" %
              (len(SMALL), len(body), took))
    finally:
        server.kill()


def stalled(binary, data, again):
    server = Server(binary, data)
    try:
        upload = server.request("PUT", "stalled", len(SMALL))
        upload.sendall(SMALL[:1000])
        time.sleep(0.5)
        began = time.time()
        server.signal(signal.SIGTERM)
        if again:
            time.sleep(1)
            assert server.process.poll() is None, server.said()
            server.signal(signal.SIGINT)
            server.exited(5)
            print("stalled, second signal: exit")
        else:
            server.exited(45)
            took = time.time() - began
            assert 29 < took < 40, took
            print("stalled: exit after %.1f s" % took)
        assert closed(upload)
    finally:
        server.kill()


def kept(binary, data):
    server = Server(binary, data)
    try:
        s3 = server.client()
        keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket="stop")["Contents"])
        assert keys == ["big", "slow"], keys
        for key, body in (("big", BIG), ("slow", SMALL)):
            assert s3.get_object(Bucket="stop", Key=key)["Body"].read() == body, key
        server.signal(signal.SIGTERM)
        server.exited(10)
    finally:
        server.kill()
    subprocess.run([binary, "scrub", data], check=True)


def main():
    binary = os.path.abspath(sys.argv[1])
    data = tempfile.mkdtemp(prefix="girnel-shutdown-")
    try:
        idle(binary, data, signal.SIGTERM)
        idle(binary, data, signal.SIGINT)
        busy(binary, data)
        stalled(binary, data, True)
        stalled(binary, data, False)
        kept(binary, data)
        print("ok")
    finally:
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
