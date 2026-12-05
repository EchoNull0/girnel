#!/usr/bin/env python3
"""Makes writes of a girnel server fail for lack of room and checks what is left.

usage: full-disk-test.py PATH-TO-GIRNEL [--dir DIR]      (needs boto3)

With --dir, an empty directory on a small file system of its own (some tens of
MiB), the disk really fills up. Without it, the server may not make any file
larger than 8 MiB (RLIMIT_FSIZE), which fails writes part of the way through
without needing a file system to fill.

Either way: a refused write must leave what was there, reading, listing and
deleting must go on working, nothing may be left under tmp/, and after a
restart the same objects must be there and a scrub must find nothing damaged.
"""
import argparse, hashlib, os, resource, shutil, signal, socket, subprocess, sys, tempfile, time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
MIB = 1 << 20
LIMIT = 8 * MIB
PART = 5 * MIB
LARGEST_DISK = 512 * MIB


def limit_files():
    # Ignored signals stay ignored in the server, so a write fails instead.
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))


class Server:
    def __init__(self, binary, data, limited):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV,
            stdout=self.log, stderr=self.log, preexec_fn=limit_files if limited else None)
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    break
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        if self.process.poll() is not None:
            raise SystemExit("server did not start: " + self.said())
        self.s3 = boto3.session.Session().client(
            "s3", endpoint_url="http://127.0.0.1:%d" % self.port, region_name="us-east-1",
            aws_access_key_id="testkey", aws_secret_access_key="testsecret",
            config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1},
                          connect_timeout=2, read_timeout=60, proxies={}))

    def said(self):
        self.log.seek(0)
        return self.log.read().decode(errors="replace")[-4000:]

    def stop(self):
        self.process.kill()
        self.process.wait()


def refused(call, **arguments):
    """Runs a call that has to fail for lack of room; returns the status."""
    try:
        call(**arguments)
    except ClientError as e:
        status = e.response["ResponseMetadata"]["HTTPStatusCode"]
        assert status in (500, 507), e.response
        return status
    except BotoCoreError as e:
        # The server answered before taking the whole body and hung up.
        return type(e).__name__
    raise AssertionError("succeeded without room: %r" % (arguments.get("Key"),))


def attempt(call, **arguments):
    """Runs a call that may or may not find room."""
    try:
        return call(**arguments)
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] in (500, 507), e.response
    except BotoCoreError:
        pass
    return None


def state(s3):
    """Everything a client can see: versions, their data and their tags."""
    found = {}
    for bucket in ("plain", "kept"):
        listing = s3.list_object_versions(Bucket=bucket)
        assert not listing["IsTruncated"]
        for v in listing.get("Versions", []):
            which = {"Bucket": bucket, "Key": v["Key"], "VersionId": v["VersionId"]}
            body = s3.get_object(**which)["Body"].read()
            tags = s3.get_object_tagging(**which)["TagSet"]
            found[bucket, v["Key"], v["VersionId"]] = (
                hashlib.sha256(body).hexdigest(), tuple((t["Key"], t["Value"]) for t in tags),
                v["IsLatest"])
        for m in listing.get("DeleteMarkers", []):
            found[bucket, m["Key"], m["VersionId"]] = ("marker", (), m["IsLatest"])
    return found


def check_clean(data):
    left = os.listdir(os.path.join(data, "tmp"))
    assert not left, "left under tmp/: %r" % left


def run(binary, data, limited):
    server = Server(binary, data, limited)
    try:
        s3 = server.s3
        s3.create_bucket(Bucket="plain")
        s3.create_bucket(Bucket="kept")
        s3.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})
        old = os.urandom(100000)
        for bucket in ("plain", "kept"):
            s3.put_object(Bucket=bucket, Key="old", Body=old, Tagging="t=before")
        upload = s3.create_multipart_upload(Bucket="plain", Key="joined")["UploadId"]
        pieces = [os.urandom(PART), os.urandom(PART)]
        parts = []
        for number, piece in enumerate(pieces, 1):
            r = s3.upload_part(Bucket="plain", Key="joined", UploadId=upload,
                               PartNumber=number, Body=piece)
            parts.append({"PartNumber": number, "ETag": r["ETag"]})
        complete = dict(Bucket="plain", Key="joined", UploadId=upload,
                        MultipartUpload={"Parts": parts})

        fillers = []
        if not limited:
            # Large pieces first, then smaller, until not even a small one fits.
            for size in (MIB, 64 * 1024, 4096):
                body = os.urandom(size)
                while True:
                    key = "fill/%05d" % len(fillers)
                    if attempt(s3.put_object, Bucket="plain", Key=key, Body=body) is None:
                        break
                    fillers.append(key)
                    assert len(fillers) < 5000, "the disk does not fill up"
            assert fillers, "no room even before filling"

        before = state(s3)
        big = os.urandom(LIMIT + MIB)
        statuses = []
        for bucket in ("plain", "kept"):
            for key in ("old", "new"):
                statuses.append(refused(s3.put_object, Bucket=bucket, Key=key, Body=big))
        statuses.append(refused(s3.upload_part, Bucket="plain", Key="joined", UploadId=upload,
                                PartNumber=3, Body=big))
        statuses.append(refused(s3.complete_multipart_upload, **complete))
        assert state(s3) == before, "a refused write changed something"
        check_clean(data)
        listed = s3.list_parts(Bucket="plain", Key="joined", UploadId=upload)["Parts"]
        assert [p["PartNumber"] for p in listed] == [1, 2], listed

        if not limited:
            assert 507 in statuses, statuses
            # Small changes may still find room; whatever is answered must hold.
            for bucket in ("plain", "kept"):
                tagged = attempt(s3.put_object_tagging, Bucket=bucket, Key="old",
                                 Tagging={"TagSet": [{"Key": "t", "Value": "after"}]})
                tags = s3.get_object_tagging(Bucket=bucket, Key="old")["TagSet"]
                if tagged is not None:
                    assert tags[0]["Value"] == "after", tags
            attempt(s3.delete_object, Bucket="kept", Key="old")

        # What is there stays when the server restarts on the full disk.
        before = state(s3)
        server.stop()
        server = Server(binary, data, limited)
        s3 = server.s3
        assert state(s3) == before, "a restart changed something"
        check_clean(data)

        # Deleting works and makes room again.
        for key in fillers:
            s3.delete_object(Bucket="plain", Key=key)
        s3.put_object(Bucket="plain", Key="after", Body=old)
        assert s3.get_object(Bucket="plain", Key="after")["Body"].read() == old
        if limited:
            refused(s3.complete_multipart_upload, **complete)
        else:
            s3.complete_multipart_upload(**complete)
            assert s3.get_object(Bucket="plain", Key="joined")["Body"].read() == b"".join(pieces)
        assert s3.get_object(Bucket="plain", Key="old")["Body"].read() == old
        last = state(s3)
        server.stop()
        server = Server(binary, data, limited)
        assert state(server.s3) == last, "the second restart changed something"
    except BaseException:
        print(server.said(), file=sys.stderr)
        raise
    finally:
        server.stop()
    scrub = subprocess.run([binary, "scrub", data], capture_output=True, text=True)
    assert scrub.returncode == 0, scrub.stdout + scrub.stderr
    print("ok: %s, %d fillers, refusals %s" % (
        "files limited to 8 MiB" if limited else "full disk", len(fillers), statuses))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--dir")
    a = p.parse_args()
    binary = os.path.abspath(a.binary)
    if a.dir:
        # It gets filled to the last block, so not just any directory.
        assert not [n for n in os.listdir(a.dir) if n != "lost+found"], "--dir must be empty"
        assert shutil.disk_usage(a.dir).total <= LARGEST_DISK, "--dir is not on a small file system"
        run(binary, os.path.join(a.dir, "data"), False)
    else:
        with tempfile.TemporaryDirectory() as work:
            run(binary, os.path.join(work, "data"), True)


if __name__ == "__main__":
    main()
