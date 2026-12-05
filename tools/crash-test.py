#!/usr/bin/env python3
"""Kills a busy girnel server again and again and checks what is left.

usage: crash-test.py PATH-TO-GIRNEL [ROUNDS [SEED]]      (needs boto3)

Writers put, delete, copy and join multipart uploads, each on its own keys, and
the server is killed at a random moment. The bucket starts unversioned, is then
versioned and later suspended. One more writer places and lifts legal holds in
a bucket with object lock and tries to delete what is held. After the restart every answered change must be
there, including every version that was given an id; the one change each writer had in flight must have happened
completely or not at all; and a scrub must find nothing damaged, neither after
the kill nor, run with --live, beside the writing server.

This covers the death of the process. It says nothing about power loss, where
what was flushed is up to the operating system and the disk.
"""
import hashlib, os, random, shutil, socket, subprocess, sys, tempfile, threading, time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
WRITERS = 6
KEYS = 8
PART = 5 * 1024 * 1024


class Server:
    def __init__(self, binary, data):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.proc = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV,
            stderr=subprocess.PIPE, text=True)
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        raise SystemExit("server did not start: " + self.stop())

    def client(self):
        return boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                          connect_timeout=2, read_timeout=20, proxies={}))

    def stop(self):
        """Kills the server and returns what it complained about."""
        self.proc.kill()
        return self.proc.communicate()[1]


def digest(data):
    return None if data is None else hashlib.sha256(data).hexdigest()


class Writer:
    def __init__(self, number, seed):
        self.random = random.Random(seed * 1000 + number)
        self.keys = ["w%d/%d" % (number, i) for i in range(KEYS)]
        self.content = {}       # key -> bytes, as last answered
        self.tags = {}          # key -> value of the tag "t", or None
        self.pending = None     # (key, bytes or None, tag) sent but not answered
        self.versions = {}      # (key, version id) -> digest of an answered version
        self.answered = {}      # operation -> count
        self.error = None

    def data(self):
        r = self.random
        size = r.choice([0, r.randrange(1, 100), r.randrange(1, 200000), r.randrange(1 << 20, 3 << 20)])
        return r.randbytes(size)

    def step(self, s3):
        r = self.random
        key = r.choice(self.keys)
        kind = r.choices(["put", "delete", "copy", "multipart", "tag"], [6, 2, 2, 1, 3])[0]
        if kind in ("copy", "tag") and not self.content:
            kind = "put"
        tag = None
        if kind == "put":
            body = self.data()
            tag = r.choice([None, "born%d" % r.randrange(1000)])
            self.pending = (key, body, tag)
            r = s3.put_object(Bucket="crash", Key=key, Body=body,
                              **({"Tagging": "t=" + tag} if tag else {}))
            assert r.get("ETag") == '"%s"' % hashlib.md5(body).hexdigest(), r
            self.keep(key, r, body)
        elif kind == "delete":
            body = None
            self.pending = (key, body, tag)
            s3.delete_object(Bucket="crash", Key=key)
        elif kind == "copy":
            source = r.choice(sorted(self.content))
            body = self.content[source]
            if source == key:
                return
            tag = self.tags.get(source)
            self.pending = (key, body, tag)
            r = s3.copy_object(Bucket="crash", Key=key, CopySource={"Bucket": "crash", "Key": source})
            self.keep(key, r, body)
        elif kind == "tag":
            key = r.choice(sorted(self.content))
            body = self.content[key]
            tag = r.choice([None, "set%d" % r.randrange(1000)])
            self.pending = (key, body, tag)
            s3.put_object_tagging(Bucket="crash", Key=key, Tagging={
                "TagSet": [{"Key": "t", "Value": tag}] if tag else []})
        else:
            pieces = [r.randbytes(PART), self.data()]
            body = b"".join(pieces)
            up = s3.create_multipart_upload(Bucket="crash", Key=key)["UploadId"]
            parts = []
            for n, piece in enumerate(pieces, 1):
                etag = s3.upload_part(Bucket="crash", Key=key, UploadId=up, PartNumber=n,
                                      Body=piece)["ETag"]
                parts.append({"PartNumber": n, "ETag": etag})
            # Only the completion changes what the key holds.
            self.pending = (key, body, tag)
            r = s3.complete_multipart_upload(Bucket="crash", Key=key, UploadId=up,
                                             MultipartUpload={"Parts": parts})
            self.keep(key, r, body)
        if body is None:
            self.content.pop(key, None)
        else:
            self.content[key] = body
        self.tags[key] = tag
        self.pending = None
        self.answered[kind] = self.answered.get(kind, 0) + 1

    def keep(self, key, answer, body):
        if "VersionId" in answer:
            self.versions[key, answer["VersionId"]] = digest(body)

    def check_versions(self, s3, listed):
        """Every version with an id is still listed; a few are read back."""
        lost = set(self.versions) - listed
        assert not lost, "lost versions: %r" % sorted(lost)[:5]
        for key, version in self.random.sample(sorted(self.versions), min(3, len(self.versions))):
            got = s3.get_object(Bucket="crash", Key=key, VersionId=version)["Body"].read()
            assert digest(got) == self.versions[key, version], (key, version)

    def run(self, s3, stop):
        try:
            while not stop.is_set():
                self.step(s3)
        except (BotoCoreError, ClientError, OSError) as e:
            # Expected once the server is gone; a fault before that is not.
            if not stop.is_set():
                self.error = e
        except Exception as e:
            self.error = e

    def check(self, s3, stored):
        """Compares the server with what this writer was told; returns whether
        the change in flight had happened."""
        happened = None
        for key in self.keys:
            got = tag = None
            if key in stored:
                got = s3.get_object(Bucket="crash", Key=key)["Body"].read()
                tags = s3.get_object_tagging(Bucket="crash", Key=key)["TagSet"]
                tag = tags[0]["Value"] if tags else None
            found = (digest(got), tag)
            want = self.content.get(key)
            want = (digest(want), None if want is None else self.tags.get(key))
            if self.pending and self.pending[0] == key:
                new = self.pending[1]
                new = (digest(new), None if new is None else self.pending[2])
                assert found in (want, new), "%s is neither the old nor the new object" % key
                if want != new:
                    happened = found == new
            else:
                assert found == want, "%s lost an answered change: %r, not %r" % (key, found, want)
            self.tags[key] = tag
            if got is None:
                self.content.pop(key, None)
            else:
                self.content[key] = got
        self.pending = None
        return happened


class Holder:
    """Locks, unlocks and deletes versions in a bucket with object lock."""

    def __init__(self, seed):
        self.random = random.Random(seed * 1000 + 999)
        self.held = {}          # (key, version id) -> held, as last answered
        self.pending = None     # (key and id, True, False or None for deletion)
        self.counts = {"locked": 0, "refused": 0}
        self.error = None

    def step(self, s3):
        r = self.random
        if len(self.held) < 4 or r.random() < 0.2:
            on = r.random() < 0.5
            key = "k%d" % r.randrange(4)
            # An unanswered put leaves a version nobody has the id of.
            got = s3.put_object(Bucket="vault", Key=key, Body=b"v",
                                ObjectLockLegalHoldStatus="ON" if on else "OFF")
            self.held[key, got["VersionId"]] = on
            return
        which = r.choice(sorted(self.held))
        args = {"Bucket": "vault", "Key": which[0], "VersionId": which[1]}
        if r.random() < 0.5:
            on = not self.held[which]
            self.pending = (which, on)
            s3.put_object_legal_hold(LegalHold={"Status": "ON" if on else "OFF"}, **args)
            self.held[which] = on
            self.counts["locked"] += 1
        elif self.held[which]:
            try:
                s3.delete_object(**args)
            except ClientError as e:
                assert e.response["Error"]["Code"] == "AccessDenied", e
                self.counts["refused"] += 1
            else:
                raise AssertionError("deleted a held version")
        else:
            self.pending = (which, None)
            s3.delete_object(**args)
            del self.held[which]
        self.pending = None

    run = Writer.run

    def check(self, s3):
        stored = set()
        for page in s3.get_paginator("list_object_versions").paginate(Bucket="vault"):
            stored.update((v["Key"], v["VersionId"]) for v in page.get("Versions", []))
        for which, on in list(self.held.items()):
            pending = self.pending[1] if self.pending and self.pending[0] == which else on
            if which not in stored:
                assert self.pending == (which, None), "lost the version %r" % (which,)
                del self.held[which]
                continue
            got = s3.get_object_legal_hold(Bucket="vault", Key=which[0], VersionId=which[1])
            got = got["LegalHold"]["Status"] == "ON"
            assert got == on or got == pending, "lost an answered hold on %r" % (which,)
            self.held[which] = got
        self.pending = None


class LiveScrub:
    """Scrubs again and again while the writers work and the server is killed."""

    def __init__(self):
        self.runs, self.error = 0, None

    def run(self, binary, data, stop):
        while not stop.is_set() and self.error is None:
            r = subprocess.run([binary, "scrub", data, "--live"], capture_output=True, text=True)
            self.runs += 1
            if r.returncode != 0:
                self.error = r.stdout + r.stderr


def main():
    binary = os.path.abspath(sys.argv[1])
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else random.randrange(1 << 30)
    print("seed", seed)
    timing = random.Random(seed)
    data = tempfile.mkdtemp(prefix="girnel-crash-")
    writers = [Writer(n, seed) for n in range(WRITERS)]
    outcomes = {True: 0, False: 0}
    leftover = 0
    server = Server(binary, data)
    try:
        server.client().create_bucket(Bucket="crash")
        server.client().create_bucket(Bucket="vault", ObjectLockEnabledForBucket=True)
        holder = Holder(seed)
        live = LiveScrub()
        for round_number in range(rounds):
            state = {rounds // 4: "Enabled", rounds * 3 // 4: "Suspended"}.get(round_number)
            if state:
                server.client().put_bucket_versioning(
                    Bucket="crash", VersioningConfiguration={"Status": state})
            stop = threading.Event()
            threads = [threading.Thread(target=w.run, args=(server.client(), stop)) for w in writers]
            threads.append(threading.Thread(target=holder.run, args=(server.client(), stop)))
            threads.append(threading.Thread(target=live.run, args=(binary, data, stop)))
            for t in threads:
                t.start()
            time.sleep(timing.uniform(0.05, 2.0))
            stop.set()
            log = server.stop()
            for t in threads:
                t.join()
            assert live.error is None, "a live scrub found fault: " + live.error
            for w in writers + [holder]:
                assert w.error is None, "request failed while the server ran: %r" % w.error
            assert "damaged" not in log and "skipping" not in log and "I/O error" not in log, log

            scrubbed = subprocess.run([binary, "scrub", data], capture_output=True, text=True)
            assert scrubbed.returncode == 0, scrubbed.stdout + scrubbed.stderr

            server = Server(binary, data)
            assert os.listdir(os.path.join(data, "tmp")) == []
            s3 = server.client()
            stored = set()
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket="crash"):
                stored.update(o["Key"] for o in page.get("Contents", []))
            assert stored <= {k for w in writers for k in w.keys}, stored
            listed = set()
            for page in s3.get_paginator("list_object_versions").paginate(Bucket="crash"):
                listed.update((v["Key"], v["VersionId"]) for v in page.get("Versions", []))
            for w in writers:
                w.check_versions(s3, listed)
                happened = w.check(s3, stored)
                if happened is not None:
                    outcomes[happened] += 1
            holder.check(s3)
            for u in s3.list_multipart_uploads(Bucket="crash").get("Uploads", []):
                s3.abort_multipart_upload(Bucket="crash", Key=u["Key"], UploadId=u["UploadId"])
                leftover += 1
        totals = {}
        for w in writers:
            for kind, n in w.answered.items():
                totals[kind] = totals.get(kind, 0) + n
        print("answered:", ", ".join("%s %d" % i for i in sorted(totals.items())))
        print("in flight at a kill: %d had happened, %d had not; %d uploads left over"
              % (outcomes[True], outcomes[False], leftover))
        print("versions with ids kept: %d" % sum(len(w.versions) for w in writers))
        print("holds changed: %(locked)d, deletions of held versions refused: %(refused)d"
              % holder.counts)
        print("live scrubs beside the writers: %d" % live.runs)
        print("crash test: ok, %d rounds" % rounds)
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
