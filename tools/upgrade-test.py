#!/usr/bin/env python3
"""A data directory written by an older girnel, opened by a newer one.

usage: upgrade-test.py OLD-GIRNEL NEW-GIRNEL      (needs boto3)

Writes through the old binary whatever it knows how to store (what it answers
with NotImplemented is left out), notes every answer, then serves the same
directory with the new binary: the answers must be the same, the new binary
must be able to change what the old one left, and scrub must find nothing.
"""
import datetime, hashlib, importlib.util, os, shutil, subprocess, sys, tempfile

from botocore.exceptions import ClientError

spec = importlib.util.spec_from_file_location(
    "sdk", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sdk-test.py"))
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)

PART = 5 << 20
KEPT = ("ContentLength", "ContentType", "ContentEncoding", "CacheControl", "ContentDisposition",
        "ContentLanguage", "ETag", "LastModified", "Metadata", "VersionId", "TagCount",
        "ObjectLockMode", "ObjectLockRetainUntilDate", "ObjectLockLegalHoldStatus")


def known(call, **kwargs):
    """The answer, or None if this binary does not implement the request."""
    try:
        return call(**kwargs)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NotImplemented":
            return None
        raise


def write(s3):
    """Stores one of everything; returns the features and the open upload."""
    features = {"objects", "multipart"}
    s3.create_bucket(Bucket="plain")
    s3.put_object(Bucket="plain", Key="empty", Body=b"")
    s3.put_object(Bucket="plain", Key="dir/with meta ü", Body=b"hello" * 1000,
                  ContentType="text/x-test", CacheControl="no-cache",
                  ContentDisposition="inline", ContentEncoding="gzip", ContentLanguage="ko",
                  Metadata={"one": "1", "two": "a b"})
    s3.put_object(Bucket="plain", Key="big", Body=os.urandom(3 << 20))
    s3.put_object(Bucket="plain", Key="gone", Body=b"x")
    s3.delete_object(Bucket="plain", Key="gone")
    s3.copy_object(Bucket="plain", Key="copy", CopySource={"Bucket": "plain", "Key": "big"})
    done = s3.create_multipart_upload(Bucket="plain", Key="parts", Metadata={"m": "p"})
    parts = []
    for number, data in enumerate((os.urandom(PART), b"tail"), 1):
        r = s3.upload_part(Bucket="plain", Key="parts", UploadId=done["UploadId"],
                           PartNumber=number, Body=data)
        parts.append({"PartNumber": number, "ETag": r["ETag"]})
    s3.complete_multipart_upload(Bucket="plain", Key="parts", UploadId=done["UploadId"],
                                 MultipartUpload={"Parts": parts})
    pending = s3.create_multipart_upload(Bucket="plain", Key="pending")["UploadId"]
    s3.upload_part(Bucket="plain", Key="pending", UploadId=pending, PartNumber=1,
                   Body=bytes(PART))

    s3.create_bucket(Bucket="versions")
    if known(s3.put_bucket_versioning, Bucket="versions",
             VersioningConfiguration={"Status": "Enabled"}) is not None:
        features.add("versions")
        s3.put_object(Bucket="versions", Key="k", Body=b"first")
        s3.put_object(Bucket="versions", Key="k", Body=b"second")
        s3.put_object(Bucket="versions", Key="deleted", Body=b"was here")
        s3.delete_object(Bucket="versions", Key="deleted")
    if "versions" in features:
        try:
            s3.create_bucket(Bucket="locked", ObjectLockEnabledForBucket=True)
            s3.get_object_lock_configuration(Bucket="locked")
        except ClientError as e:
            if e.response["Error"]["Code"] != "NotImplemented":
                raise
        else:
            features.add("lock")
            until = datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)
            v = s3.put_object(Bucket="locked", Key="kept", Body=b"keep")["VersionId"]
            s3.put_object_retention(Bucket="locked", Key="kept", VersionId=v,
                                    Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until})
            s3.put_object_legal_hold(Bucket="locked", Key="kept", VersionId=v,
                                     LegalHold={"Status": "ON"})
    if known(s3.put_bucket_lifecycle_configuration, Bucket="plain", LifecycleConfiguration={
            "Rules": [{"ID": "far", "Status": "Enabled", "Filter": {"Prefix": "none/"},
                       "Expiration": {"Days": 3000}}]}) is not None:
        features.add("lifecycle")
    tags = {"TagSet": [{"Key": "a", "Value": "1"}]}
    if known(s3.put_object_tagging, Bucket="plain", Key="big", Tagging=tags) is not None:
        features.add("object tags")
    if known(s3.put_bucket_tagging, Bucket="plain", Tagging=tags) is not None:
        features.add("bucket tags")
    if known(s3.put_bucket_cors, Bucket="plain", CORSConfiguration={"CORSRules": [
            {"AllowedMethods": ["GET"], "AllowedOrigins": ["https://example.com"]}]}) is not None:
        features.add("cors")
    return features, pending


def picked(answer):
    return {k: answer[k] for k in KEPT if k in answer}


def snapshot(s3, features):
    """Everything the server says about what it holds, as far as `features` go."""
    out = {}
    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    out["buckets"] = buckets
    for b in buckets:
        listing = s3.list_objects_v2(Bucket=b).get("Contents", [])
        out[b, "list"] = [(o["Key"], o["Size"], o["ETag"], o["LastModified"]) for o in listing]
        for o in listing:
            r = s3.get_object(Bucket=b, Key=o["Key"])
            out[b, o["Key"]] = (picked(r), hashlib.sha256(r["Body"].read()).hexdigest())
        uploads = s3.list_multipart_uploads(Bucket=b).get("Uploads", [])
        out[b, "uploads"] = [(u["Key"], u["UploadId"]) for u in uploads]
        if "versions" in features:
            out[b, "versioning"] = s3.get_bucket_versioning(Bucket=b).get("Status")
            r = s3.list_object_versions(Bucket=b)
            out[b, "markers"] = [(m["Key"], m["VersionId"], m["IsLatest"])
                                 for m in r.get("DeleteMarkers", [])]
            for v in r.get("Versions", []):
                got = s3.get_object(Bucket=b, Key=v["Key"], VersionId=v["VersionId"])
                out[b, v["Key"], v["VersionId"]] = (
                    v["IsLatest"], picked(got), hashlib.sha256(got["Body"].read()).hexdigest())
    if "lock" in features:
        out["lock"] = s3.get_object_lock_configuration(Bucket="locked")["ObjectLockConfiguration"]
    if "lifecycle" in features:
        out["lifecycle"] = s3.get_bucket_lifecycle_configuration(Bucket="plain")["Rules"]
    if "object tags" in features:
        out["object tags"] = s3.get_object_tagging(Bucket="plain", Key="big")["TagSet"]
    if "bucket tags" in features:
        out["bucket tags"] = s3.get_bucket_tagging(Bucket="plain")["TagSet"]
    if "cors" in features:
        out["cors"] = s3.get_bucket_cors(Bucket="plain")["CORSRules"]
    return out


def same(before, after):
    differ = [k for k in before.keys() | after.keys() if before.get(k) != after.get(k)]
    for k in differ[:10]:
        print("differs:", k, "\n  before:", before.get(k), "\n  after: ", after.get(k))
    assert not differ, "%d answers differ" % len(differ)


def change(s3, features, pending):
    """The new binary works on what the old one left."""
    s3.put_object(Bucket="plain", Key="big", Body=b"replaced")
    s3.delete_object(Bucket="plain", Key="parts")
    listed = s3.list_parts(Bucket="plain", Key="pending", UploadId=pending)["Parts"]
    s3.upload_part(Bucket="plain", Key="pending", UploadId=pending, PartNumber=2, Body=b"end")
    parts = s3.list_parts(Bucket="plain", Key="pending", UploadId=pending)["Parts"]
    assert len(listed) == 1 and len(parts) == 2, parts
    s3.complete_multipart_upload(
        Bucket="plain", Key="pending", UploadId=pending,
        MultipartUpload={"Parts": [{"PartNumber": p["PartNumber"], "ETag": p["ETag"]}
                                   for p in parts]})
    assert s3.get_object(Bucket="plain", Key="pending")["Body"].read() == bytes(PART) + b"end"
    if "versions" in features:
        s3.put_object(Bucket="versions", Key="k", Body=b"third")
        versions = s3.list_object_versions(Bucket="versions", Prefix="k")["Versions"]
        assert len(versions) == 3 and versions[0]["IsLatest"], versions
    if "lock" in features:
        v = s3.list_object_versions(Bucket="locked")["Versions"][0]["VersionId"]
        sdk.expect("AccessDenied", s3.delete_object, Bucket="locked", Key="kept", VersionId=v)


def main():
    old, new = (os.path.abspath(p) for p in sys.argv[1:3])
    work = tempfile.mkdtemp(prefix="girnel-upgrade-")
    data = os.path.join(work, "data")
    server = None
    try:
        server = sdk.Server(old, data)
        features, pending = write(server.client())
        before = snapshot(server.client(), features)
        server.stop()
        server = sdk.Server(new, data)
        same(before, snapshot(server.client(), features))
        change(server.client(), features, pending)
        changed = snapshot(server.client(), features)
        server.stop()
        server = sdk.Server(new, data)
        same(changed, snapshot(server.client(), features))
        server.stop()
        server = None
        subprocess.run([new, "scrub", data], check=True, env=sdk.ENV)
        print("upgrade test: ok (%d answers; %s)" % (len(before), ", ".join(sorted(features))))
    finally:
        if server:
            server.stop()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
