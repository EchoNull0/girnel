#!/usr/bin/env python3
"""Downloads from a girnel server at slow, steady rates and sees which last.

usage: slow-reader-test.py PATH-TO-GIRNEL [MINUTES [BYTES-PER-SECOND ...]]
                                                              (needs boto3)

Each rate gets its own download over loopback, all at once. The server's side is
what is watched: after it gives up on a connection, the client may go on for a
long while reading what the system still holds. So every 10 seconds the sockets
of the server are looked at, from /proc on Linux (with what waits to be sent)
and with lsof elsewhere.
"""
import os, shutil, socket, subprocess, sys, tempfile, threading, time
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
SIZE = 64 << 20
LINUX = sys.platform.startswith("linux")


def held(server, port):
    """The server's established connections: client port -> bytes waiting."""
    found = {}
    if LINUX:
        with open("/proc/net/tcp") as table:
            for line in table.readlines()[1:]:
                f = line.split()
                local, remote = (int(a.split(":")[1], 16) for a in f[1:3])
                if local == port and f[3] == "01":
                    found[remote] = int(f[4].split(":")[0], 16)
    else:
        out = subprocess.run(
            ["lsof", "-nP", "-a", "-p", str(server.pid), "-iTCP", "-sTCP:ESTABLISHED", "-Fn"],
            capture_output=True, text=True).stdout
        for line in out.splitlines():
            if line.startswith("n") and "->" in line:
                found[int(line.rsplit(":", 1)[1])] = None
    return found


def read(sock, rate, ended, got):
    start = time.monotonic()
    try:
        while not ended.is_set():
            due = int((time.monotonic() - start) * rate) - got[0]
            if due <= 0:
                time.sleep(0.2)
                continue
            piece = sock.recv(min(due, 65536))
            if not piece:
                return
            got[0] += len(piece)
    except OSError:
        pass


def main():
    binary = os.path.abspath(sys.argv[1])
    minutes = float(sys.argv[2]) if len(sys.argv) > 2 else 12
    rates = [int(a) for a in sys.argv[3:]] or [1000, 2000, 4000, 8000, 16000, 64000]
    data = tempfile.mkdtemp(prefix="girnel-slow-")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen(
        [binary, "serve", data, "--listen", "127.0.0.1:%d" % port], env=ENV)
    ended = threading.Event()
    try:
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        s3 = boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, signature_version="s3v4",
                          proxies={}))
        s3.create_bucket(Bucket="slow")
        s3.put_object(Bucket="slow", Key="big", Body=bytes(SIZE))
        url = urlsplit(s3.generate_presigned_url(
            "get_object", Params={"Bucket": "slow", "Key": "big"}, ExpiresIn=3600))
        s3.close()
        time.sleep(1)
        before = set(held(server, port))
        readers = {}
        for rate in rates:
            sock = socket.create_connection(("127.0.0.1", port))
            sock.sendall(("GET %s?%s HTTP/1.1\r\nHost: %s\r\n\r\n"
                          % (url.path, url.query, url.netloc)).encode())
            got = [0]
            threading.Thread(target=read, args=(sock, rate, ended, got), daemon=True).start()
            readers[sock.getsockname()[1]] = {
                "rate": rate, "got": got, "sock": sock, "gone": None,
                "queue": None, "since": 0.0, "still": 0.0}
        start = time.monotonic()
        while time.monotonic() - start < minutes * 60:
            time.sleep(10)
            now = time.monotonic() - start
            open_now = {p: q for p, q in held(server, port).items() if p not in before}
            for client, r in readers.items():
                if r["gone"] is not None:
                    continue
                if client not in open_now:
                    r["gone"] = now
                    print("%6.0fs  %6d B/s: closed by the server, %d bytes read"
                          % (now, r["rate"], r["got"][0]), flush=True)
                elif LINUX and open_now[client] != r["queue"]:
                    if r["queue"] is not None:
                        print("%6.0fs  %6d B/s: waiting to be sent %d -> %d"
                              % (now, r["rate"], r["queue"], open_now[client]), flush=True)
                    r["queue"], r["since"] = open_now[client], now
                if LINUX and r["gone"] is None:
                    r["still"] = max(r["still"], now - r["since"])
        print()
        for r in readers.values():
            end = "still open" if r["gone"] is None else "closed after %.0fs" % r["gone"]
            if LINUX:
                end += ", longest with nothing leaving %.0fs" % r["still"]
            print("%6d B/s: %s, %d bytes read" % (r["rate"], end, r["got"][0]))
    finally:
        ended.set()
        server.kill()
        server.wait()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
