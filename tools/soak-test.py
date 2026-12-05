#!/usr/bin/env python3
"""Works a girnel server for a long time and watches what it holds on to.

usage: soak-test.py PATH-TO-GIRNEL [MINUTES [SEED]] [--dir DIR]      (needs boto3)

One server runs throughout. In each cycle many clients put, get, copy, list,
tag, delete and join multipart uploads in a plain and in a versioned bucket,
are refused, and leave in the middle of uploads and downloads. Then everything
is removed again, both buckets too, and the server is left alone for a while.
It must then have the open files it had after the first cycle, no files in its
data directory beyond those it started with, and memory that does not go on
growing from cycle to cycle. Runs on Linux and macOS.
"""
import argparse, ctypes, os, random, shutil, socket, statistics, struct, subprocess, sys
import tempfile, threading, time
import http.client, urllib.parse

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
WORKERS = 12
KEYS = 16
PART = 5 << 20
CYCLE = 40          # seconds of work
QUIET = 14          # seconds left alone; idle threads of the server end after 10
MIB = 1 << 20
BUCKETS = ("soak-plain", "soak-versioned")


def holdings(pid):
    """Resident memory in bytes, open files, and threads of a process."""
    if sys.platform == "linux":
        with open("/proc/%d/status" % pid) as f:
            status = dict(line.split(":", 1) for line in f)
        return (int(status["VmRSS"].split()[0]) * 1024,
                len(os.listdir("/proc/%d/fd" % pid)), int(status["Threads"]))
    # macOS: libproc, as `ps` is not available everywhere.
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    info = ctypes.create_string_buffer(96)        # struct proc_taskinfo
    if lib.proc_pidinfo(pid, 4, ctypes.c_uint64(0), info, len(info)) != len(info):
        raise OSError(ctypes.get_errno(), "proc_pidinfo")
    files = ctypes.create_string_buffer(8 * 8192)  # struct proc_fdinfo each
    n = lib.proc_pidinfo(pid, 1, ctypes.c_uint64(0), files, len(files))
    if n <= 0:
        raise OSError(ctypes.get_errno(), "proc_pidinfo")
    return (struct.unpack_from("<Q", info, 8)[0], n // 8,
            struct.unpack_from("<i", info, 84)[0])


def files_under(data):
    return sorted(os.path.relpath(os.path.join(at, name), data)
                  for at, _, names in os.walk(data) for name in names)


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
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                          retries={"total_max_attempts": 1},
                          connect_timeout=10, read_timeout=60, proxies={}))

    def said(self):
        self.log.seek(0)
        return self.log.read().decode(errors="replace")[-4000:]

    def stop(self):
        self.process.kill()
        self.process.wait()


def reset(sock):
    """Closes with a reset, as a client that dies does."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def begin(url, method, length=None):
    """Sends the head of a presigned request on a raw socket."""
    u = urllib.parse.urlsplit(url)
    sock = socket.create_connection((u.hostname, u.port), timeout=30)
    head = "%s %s?%s HTTP/1.1\r\nHost: %s\r\n" % (method, u.path, u.query, u.netloc)
    if length is not None:
        head += "Content-Length: %d\r\n" % length
    sock.sendall((head + "\r\n").encode())
    return sock


class Worker:
    def __init__(self, server, number, seed, counts):
        self.random = random.Random(seed * 1000 + number)
        self.s3 = server.client()
        self.keys = ["w%d/%d" % (number, i) for i in range(KEYS)]
        self.have = {name: {} for name in BUCKETS}     # bucket -> key -> bytes
        self.counts = counts

    def body(self):
        r = self.random
        return r.randbytes(r.choice([0, r.randrange(1, 4096), r.randrange(1, 256 << 10),
                                     r.randrange(1 * MIB, 3 * MIB)]))

    def step(self):
        r, s3 = self.random, self.s3
        bucket = r.choice(BUCKETS)
        have = self.have[bucket]
        kind = r.choices(
            ["put", "get", "range", "delete", "copy", "list", "tag", "multipart", "abort",
             "refused", "leave-upload", "leave-download"],
            [6, 6, 3, 3, 2, 2, 2, 1, 1, 2, 2, 2])[0]
        if kind in ("get", "range", "copy", "tag", "leave-download") and not have:
            kind = "put"
        key = r.choice(self.keys)
        if kind == "put":
            body = self.body()
            s3.put_object(Bucket=bucket, Key=key, Body=body)
            have[key] = body
        elif kind == "get":
            key = r.choice(sorted(have))
            assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == have[key], key
        elif kind == "range":
            key = r.choice(sorted(have))
            if not have[key]:
                return
            a = r.randrange(len(have[key]))
            b = r.randrange(a, len(have[key]))
            got = s3.get_object(Bucket=bucket, Key=key, Range="bytes=%d-%d" % (a, b))
            assert got["Body"].read() == have[key][a:b + 1], (key, a, b)
        elif kind == "delete":
            s3.delete_object(Bucket=bucket, Key=key)
            have.pop(key, None)
        elif kind == "copy":
            source = r.choice(sorted(have))
            if source == key:
                return
            s3.copy_object(Bucket=bucket, Key=key, CopySource={"Bucket": bucket, "Key": source})
            have[key] = have[source]
        elif kind == "list":
            if r.random() < 0.5:
                s3.list_objects_v2(Bucket=bucket, Delimiter="/", MaxKeys=r.randrange(1, 50))
            else:
                s3.list_object_versions(Bucket=bucket, MaxKeys=r.randrange(1, 200))
            s3.list_multipart_uploads(Bucket=bucket)
        elif kind == "tag":
            key = r.choice(sorted(have))
            s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={
                "TagSet": [{"Key": "t", "Value": str(r.randrange(1000))}]})
            s3.get_object_tagging(Bucket=bucket, Key=key)
        elif kind in ("multipart", "abort"):
            which = {"Bucket": bucket, "Key": key}
            which["UploadId"] = s3.create_multipart_upload(**which)["UploadId"]
            pieces = [r.randbytes(PART), self.body()]
            parts = [{"PartNumber": n,
                      "ETag": s3.upload_part(PartNumber=n, Body=p, **which)["ETag"]}
                     for n, p in enumerate(pieces, 1)]
            if kind == "abort":
                s3.abort_multipart_upload(**which)
            else:
                s3.complete_multipart_upload(MultipartUpload={"Parts": parts}, **which)
                have[key] = b"".join(pieces)
        elif kind == "refused":
            # A signature that does not fit, with a body behind it.
            url = s3.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": key})
            u = urllib.parse.urlsplit(url[:-4] + ("0000" if url[-4:] != "0000" else "1111"))
            c = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
            try:
                c.request("PUT", u.path + "?" + u.query, body=r.randbytes(r.randrange(1, MIB)))
                answer = c.getresponse()
                answer.read()
                assert answer.status == 403, answer.status
            finally:
                c.close()
        elif kind == "leave-upload":
            # Another key, which nobody may ever find.
            url = s3.generate_presigned_url(
                "put_object", Params={"Bucket": bucket, "Key": "never/" + key})
            sock = begin(url, "PUT", 2 * MIB)
            # A reset only with little sent: macOS sometimes loses the reset of
            # a connection with much in flight, and the server then learns of
            # it only when its 60 seconds for a stalled body are over.
            if r.random() < 0.5:
                sock.sendall(r.randbytes(r.randrange(0, 16 << 10)))
                reset(sock)
            else:
                sock.sendall(r.randbytes(r.randrange(0, MIB)))
                sock.close()
        else:
            key = r.choice(sorted(have))
            url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key})
            sock = begin(url, "GET")
            assert sock.recv(r.randrange(1, 4096)).startswith(b"H")
            reset(sock) if r.random() < 0.5 else sock.close()
        self.counts[kind] = self.counts.get(kind, 0) + 1

    def work(self, until, errors):
        try:
            while time.time() < until and not errors:
                self.step()
        except BaseException as e:
            errors.append(e)


def empty(s3, bucket):
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for u in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            assert not v["Key"].startswith("never/"), "a cut-off upload was stored: %r" % v
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def cycle(server, number, seed, counts):
    s3 = server.client()
    for bucket in BUCKETS:
        s3.create_bucket(Bucket=bucket)
    s3.put_bucket_versioning(Bucket=BUCKETS[1], VersioningConfiguration={"Status": "Enabled"})
    workers = [Worker(server, i, seed * 100 + number, counts) for i in range(WORKERS)]
    errors, until = [], time.time() + CYCLE
    threads = [threading.Thread(target=w.work, args=(until, errors)) for w in workers]
    for t in threads:
        t.start()
    peak = (0, 0)
    while any(t.is_alive() for t in threads):
        rss, files, _ = holdings(server.process.pid)
        peak = (max(peak[0], rss), max(peak[1], files))
        time.sleep(0.5)
    for t in threads:
        t.join()
    if errors:
        raise errors[0]
    for bucket in BUCKETS:
        empty(s3, bucket)
    for w in workers:
        w.s3.close()
    s3.close()
    return peak


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("minutes", nargs="?", type=float, default=10)
    p.add_argument("seed", nargs="?", type=int, default=1)
    p.add_argument("--dir", help="where to make the data directory")
    args = p.parse_args()
    binary = os.path.abspath(args.binary)
    data = tempfile.mkdtemp(prefix="girnel-soak-", dir=args.dir)
    cycles = max(6, round(args.minutes * 60 / (CYCLE + QUIET)))
    server = Server(binary, data)
    try:
        at_start = files_under(data)
        counts, rested = {}, []
        for number in range(cycles):
            peak = cycle(server, number, args.seed, counts)
            time.sleep(QUIET)
            now = holdings(server.process.pid)
            rested.append(now)
            print("cycle %2d/%d: at rest %.1f MiB, %d open files, %d threads; "
                  "busy up to %.1f MiB, %d open files; %d operations so far"
                  % (number + 1, cycles, now[0] / MIB, now[1], now[2],
                     peak[0] / MIB, peak[1], sum(counts.values())), flush=True)
            left = files_under(data)
            assert left == at_start, "files left behind: %r" % sorted(set(left) ^ set(at_start))[:10]
            assert now[1] <= rested[0][1], "open files: %d, after the first cycle %d" % (
                now[1], rested[0][1])
            assert server.process.poll() is None, "the server ended"
        # The first cycle fills pools and the allocator; compare what follows.
        later = [r[0] for r in rested[1:]]
        early = statistics.median(later[:len(later) // 2])
        late = statistics.median(later[len(later) // 2:])
        print("memory at rest, median: %.1f MiB early, %.1f MiB late" % (early / MIB, late / MIB))
        assert late <= early * 1.25 + 16 * MIB, "memory goes on growing"
        said = server.said()
        assert "panic" not in said, said
        print("operations:", ", ".join("%s %d" % kv for kv in sorted(counts.items())))
        server.stop()
        subprocess.run([binary, "scrub", data], check=True)
        print("ok")
    except BaseException:
        print(server.said(), file=sys.stderr)
        raise
    finally:
        server.stop()
        shutil.rmtree(data)


if __name__ == "__main__":
    main()
