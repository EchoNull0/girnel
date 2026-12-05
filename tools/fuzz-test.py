#!/usr/bin/env python3
"""Sends a girnel server broken requests and checks that it takes them calmly.

usage: fuzz-test.py PATH-TO-GIRNEL [REQUESTS [SEED]]

Each request starts as a good one, has some of its parts damaged, and is then
signed, so that the damage reaches what is behind the signature check; some are
damaged again after signing. No request may be answered with a server error,
make the server panic or leave it waiting, and none of them may touch a bucket
it does not name. Every so often the server is stopped, the store scrubbed and
the server started again: nothing a request stored may keep it from opening.
Needs only the standard library.
"""
import base64, datetime, hashlib, hmac, json, os, random, shutil, socket, subprocess, sys
import tempfile, time, urllib.parse, zlib

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
CANARY = b"left alone" * 1000


class Server:
    def __init__(self, binary, data):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=ENV,
            stderr=self.log)
        for _ in range(400):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        raise AssertionError("server did not start: " + self.stop())

    def stop(self):
        """Kills the server and returns what it complained about."""
        self.proc.kill()
        self.proc.wait()
        self.log.seek(0)
        return self.log.read().decode(errors="replace")


def mac(key, text):
    return hmac.new(key, text.encode() if isinstance(text, str) else text, hashlib.sha256).digest()


def signing_key(day):
    key = mac(b"AWS4testsecret", day)
    for part in ("us-east-1", "s3", "aws4_request"):
        key = mac(key, part)
    return key


def encode(text, keep=""):
    return urllib.parse.quote(text, safe="-._~" + keep)


class Request:
    def __init__(self, method, path, query=(), headers=(), body=b""):
        self.method, self.path, self.body = method, path, body
        self.query, self.headers = list(query), list(headers)

    def copy(self):
        return Request(self.method, self.path, self.query, self.headers, self.body)

    def wire(self, how="header"):
        """The bytes of the request, signed in its header or in its query."""
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        scope = day + "/us-east-1/s3/aws4_request"
        headers = [("host", "127.0.0.1")] + [(n.lower(), v) for n, v in self.headers]
        query = list(self.query)
        if how == "header":
            payload = dict(headers).get("x-amz-content-sha256")
            if payload is None:
                payload = hashlib.sha256(self.body).hexdigest()
                headers.append(("x-amz-content-sha256", payload))
            headers.append(("x-amz-date", stamp))
        else:
            payload = "UNSIGNED-PAYLOAD"
        names = ";".join(sorted({n for n, _ in headers}))
        if how == "query":
            query += [("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
                      ("X-Amz-Credential", "testkey/" + scope), ("X-Amz-Date", stamp),
                      ("X-Amz-Expires", "60"), ("X-Amz-SignedHeaders", names)]
        pairs = sorted((encode(k), encode(v)) for k, v in query)
        path = encode(self.path, "/")
        lines = "".join(
            "%s:%s\n" % (n, ",".join(" ".join(v.split()) for m, v in headers if m == n))
            for n in names.split(";"))
        canonical = "\n".join([self.method, path, "&".join("%s=%s" % p for p in pairs),
                               lines, names, payload])
        signature = mac(signing_key(day), "\n".join(
            ["AWS4-HMAC-SHA256", stamp, scope,
             hashlib.sha256(canonical.encode()).hexdigest()])).hex()
        if how == "query":
            pairs.append(("X-Amz-Signature", signature))
        else:
            headers.append(("authorization", "AWS4-HMAC-SHA256 Credential=testkey/%s, "
                            "SignedHeaders=%s, Signature=%s" % (scope, names, signature)))
        if pairs:
            path += "?" + "&".join("%s=%s" % p for p in pairs)
        if not any(n == "content-length" for n, _ in headers):
            headers.append(("content-length", str(len(self.body))))
        headers.append(("connection", "close"))
        head = "%s %s HTTP/1.1\r\n" % (self.method, path)
        head += "".join("%s: %s\r\n" % h for h in headers)
        return head.encode() + b"\r\n" + self.body


def send(port, data, whole=True):
    """The status and body of the answer; no status if the server hung up."""
    got = b""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        try:
            s.sendall(data)
        except OSError:
            pass            # answered and closed before it had it all
        # A request that promised more than it sends is cut off after a while.
        # Not at once: the server takes a closed side for a client that left.
        # One that was sent whole is given its time; a flush can take a while.
        s.settimeout(10 if whole else 0.5)
        cut = False
        while True:
            try:
                piece = s.recv(65536)
            except socket.timeout:
                assert not cut, "left waiting: %r" % data[:3000]
                cut = True
                s.settimeout(10)
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            except ConnectionError:
                break
            if not piece:
                break
            got += piece
    status = got.split(b" ", 2)
    return (int(status[1]) if len(status) > 1 else None), got.partition(b"\r\n\r\n")[2]


def form(random_, bucket):
    """A POST upload whose policy is damaged before it is signed."""
    now = datetime.datetime.now(datetime.timezone.utc)
    day = now.strftime("%Y%m%d")
    fields = {"key": "form/${filename}", "x-amz-algorithm": "AWS4-HMAC-SHA256",
              "x-amz-credential": "testkey/%s/us-east-1/s3/aws4_request" % day,
              "x-amz-date": now.strftime("%Y%m%dT%H%M%SZ"),
              "x-amz-meta-a": "b", "success_action_status": "201",
              "tagging": "<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>"}
    conditions = [{"bucket": bucket}, ["starts-with", "$key", ""], ["content-length-range", 0, 100000]]
    conditions += [["eq", "$" + n, v] for n, v in fields.items() if n != "key"]
    expires = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    policy = json.dumps({"expiration": expires, "conditions": conditions}).encode()
    if random_.random() < 0.6:
        policy = damage(random_, policy)
    fields["policy"] = base64.b64encode(policy).decode()
    if random_.random() < 0.1:
        fields["policy"] = damage(random_, fields["policy"].encode()).decode("latin-1")
    fields["x-amz-signature"] = mac(signing_key(day), fields["policy"].encode("latin-1", "replace")).hex()
    if random_.random() < 0.2:
        name = random_.choice(sorted(fields))
        fields[name] = damage(random_, fields[name].encode()).decode("latin-1")
    body = b""
    for name, value in fields.items():
        body += ('--edge\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
                 % (name, value)).encode("utf-8", "replace")
    body += b'--edge\r\nContent-Disposition: form-data; name="file"; filename="f"\r\n\r\n'
    body += b"content\r\n--edge--\r\n"
    if random_.random() < 0.4:
        body = damage(random_, body)
    head = ("POST /%s HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n"
            "content-type: multipart/form-data; boundary=edge\r\ncontent-length: %d\r\n\r\n"
            % (bucket, len(body)))
    return head.encode() + body


TOKENS = [b"", b"0", b"-1", b"1", b"18446744073709551615", b"18446744073709551616",
          b"9" * 40, b"<", b">", b"</", b"&", b"&#x0;", b"&amp;", b"\x00", b"\xff", b"\xc3\xa9",
          "한".encode(), b"\r\n", b"\n", b" ", b"\t", b'"', b"'", b"\\", b"\\u0000", b"\\ud800",
          b"%", b"%00", b"%ff", b"/", b"//", b"..", b"=", b",", b";", b":", b"*", b"?", b"{", b"}",
          b"[", b"]", b"[" * 5000, b"<a>" * 5000, b"x" * 3000, b"true", b"null", b"1e999",
          b"2026-13-45T99:99:99Z", b"9999-12-31T23:59:59Z", b"0000-01-01T00:00:00Z",
          b"bytes=", b"--edge", b"<!DOCTYPE a [<!ENTITY b \"c\">]>", b"<![CDATA["]


def damage(r, data):
    for _ in range(r.choice([1, 1, 1, 2, 3, 6])):
        at = r.randrange(len(data) + 1)
        end = min(len(data), at + r.choice([0, 1, 1, 4, 16, 200]))
        kind = r.randrange(6)
        if kind == 0:
            data = data[:at] + r.choice(TOKENS) + data[end:]
        elif kind == 1:
            data = data[:at] + r.randbytes(r.randrange(1, 8)) + data[end:]
        elif kind == 2:
            data = data[:at] + data[end:]
        elif kind == 3:
            data = data[:end] + data[at:end] * r.choice([1, 2, 30]) + data[end:]
        elif kind == 4:
            data = data[:at]
        else:
            # A number somewhere becomes another.
            digits = [i for i, c in enumerate(data) if 48 <= c <= 57]
            if digits:
                i = r.choice(digits)
                data = data[:i] + r.choice(TOKENS[:7]) + data[i + 1:]
        data = data[:200000]
    return data


def damage_text(r, text):
    return damage(r, text.encode()).decode("utf-8", "replace")


def seeds(upload):
    """Good requests to start from, on the buckets `fuzz` and `held`."""
    def xml(method, what, body, bucket="fuzz", key="", headers=()):
        md5 = base64.b64encode(hashlib.md5(body.encode()).digest()).decode()
        return Request(method, "/%s%s" % (bucket, key), [(what, "")],
                       [("content-md5", md5)] + list(headers), body.encode())

    tag = "<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>"
    crc = base64.b64encode(zlib.crc32(b"hello").to_bytes(4, "big")).decode()
    chunked = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:%s\r\n\r\n" % crc.encode()
    out = [
        Request("PUT", "/fuzz/a", headers=[
            ("content-type", "text/plain"), ("x-amz-meta-a", "b"), ("x-amz-tagging", "a=b&c=d"),
            ("x-amz-checksum-crc32", crc), ("if-none-match", "*")], body=b"hello"),
        Request("PUT", "/fuzz/chunked", headers=[
            ("content-encoding", "aws-chunked"), ("x-amz-decoded-content-length", "5"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")], body=chunked),
        Request("GET", "/fuzz/a", headers=[("range", "bytes=1-3"), ("if-match", '"x"'),
                                           ("if-modified-since", "Sat, 05 Dec 2026 00:00:00 GMT")]),
        Request("GET", "/fuzz/a", [("partNumber", "1"), ("versionId", "null"),
                                   ("response-content-type", "a/b")]),
        Request("HEAD", "/fuzz/a", headers=[("x-amz-checksum-mode", "ENABLED")]),
        Request("GET", "/fuzz", [("list-type", "2"), ("prefix", "a"), ("delimiter", "/"),
                                 ("max-keys", "2"), ("continuation-token", "61"),
                                 ("start-after", "a"), ("encoding-type", "url")]),
        Request("GET", "/fuzz", [("marker", "a"), ("max-keys", "1")]),
        Request("GET", "/fuzz", [("versions", ""), ("key-marker", "a"),
                                 ("version-id-marker", "null")]),
        Request("GET", "/fuzz", [("uploads", ""), ("key-marker", "a"), ("max-uploads", "1")]),
        Request("PUT", "/fuzz/copy", headers=[
            ("x-amz-copy-source", "/fuzz/a?versionId=null"), ("x-amz-metadata-directive", "REPLACE"),
            ("x-amz-copy-source-if-match", '"x"'), ("x-amz-tagging-directive", "COPY")]),
        Request("DELETE", "/fuzz/copy", headers=[("if-match", "*")]),
        Request("POST", "/fuzz/m", [("uploads", "")], [("x-amz-checksum-algorithm", "CRC32")]),
        Request("PUT", "/fuzz/m", [("partNumber", "1"), ("uploadId", upload)], body=b"hello"),
        Request("PUT", "/fuzz/m", [("partNumber", "2"), ("uploadId", upload)], [
            ("x-amz-copy-source", "/fuzz/a"), ("x-amz-copy-source-range", "bytes=0-1")]),
        Request("GET", "/fuzz/m", [("uploadId", upload), ("max-parts", "1")]),
        Request("POST", "/fuzz/m", [("uploadId", upload)], body=(
            b"<CompleteMultipartUpload><Part><ETag>\"5d41402abc4b2a76b9719d911017c592\"</ETag>"
            b"<PartNumber>1</PartNumber></Part></CompleteMultipartUpload>")),
        xml("POST", "delete", "<Delete><Quiet>false</Quiet><Object><Key>copy</Key>"
            "<VersionId>null</VersionId></Object></Delete>"),
        xml("PUT", "tagging", tag),
        xml("PUT", "tagging", tag, key="/a"),
        xml("PUT", "cors", "<CORSConfiguration><CORSRule><ID>r</ID><AllowedOrigin>http://*.test"
            "</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedHeader>*</AllowedHeader>"
            "<ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>10</MaxAgeSeconds></CORSRule>"
            "</CORSConfiguration>"),
        xml("PUT", "lifecycle", "<LifecycleConfiguration><Rule><ID>r</ID><Filter><And>"
            "<Prefix>p</Prefix><Tag><Key>a</Key><Value>b</Value></Tag><ObjectSizeGreaterThan>1"
            "</ObjectSizeGreaterThan></And></Filter><Status>Disabled</Status><Expiration><Days>1"
            "</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays>"
            "<NewerNoncurrentVersions>1</NewerNoncurrentVersions></NoncurrentVersionExpiration>"
            "</Rule></LifecycleConfiguration>"),
        xml("PUT", "lifecycle", "<LifecycleConfiguration><Rule><Prefix>q</Prefix><Status>Disabled"
            "</Status><Expiration><Date>2030-01-01T00:00:00Z</Date></Expiration></Rule>"
            "<Rule><Prefix>a</Prefix><Status>Disabled</Status><AbortIncompleteMultipartUpload>"
            "<DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>"
            "</LifecycleConfiguration>"),
        xml("PUT", "versioning", "<VersioningConfiguration><Status>Enabled</Status>"
            "</VersioningConfiguration>"),
        xml("PUT", "object-lock", "<ObjectLockConfiguration><ObjectLockEnabled>Enabled"
            "</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days>"
            "</DefaultRetention></Rule></ObjectLockConfiguration>", bucket="held"),
        xml("PUT", "retention", "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>"
            "2030-01-01T00:00:00Z</RetainUntilDate></Retention>", bucket="held", key="/h",
            headers=[("x-amz-bypass-governance-retention", "true")]),
        xml("PUT", "legal-hold", "<LegalHold><Status>ON</Status></LegalHold>",
            bucket="held", key="/h"),
        Request("PUT", "/held/h", headers=[
            ("x-amz-object-lock-mode", "GOVERNANCE"),
            ("x-amz-object-lock-retain-until-date", "2030-01-01T00:00:00Z"),
            ("x-amz-object-lock-legal-hold", "OFF"),
            ("content-md5", "XUFAKrxLKna5cZ2REBfFkg==")], body=b"hello"),
        Request("PUT", "/fuzz-new", headers=[("x-amz-bucket-object-lock-enabled", "true")]),
        Request("DELETE", "/fuzz-new"),
        Request("OPTIONS", "/fuzz/a", headers=[
            ("origin", "http://x.test"), ("access-control-request-method", "GET"),
            ("access-control-request-headers", "a, b")]),
    ]
    for what in ("tagging", "cors", "lifecycle", "versioning", "location", "object-lock"):
        out.append(Request("GET", "/fuzz", [(what, "")]))
    for what in ("tagging", "cors", "lifecycle"):
        out.append(Request("DELETE", "/fuzz", [(what, "")]))
    return out


def mutate(r, request):
    q = request.copy()
    for _ in range(r.choice([1, 1, 2, 3])):
        kind = r.choices(["body", "header", "query", "path", "method"], [5, 4, 3, 1, 0.3])[0]
        if kind == "body" and q.body:
            q.body = damage(r, q.body)
            # Mostly keep the digest right, so the body is looked into.
            if r.random() < 0.9:
                md5 = base64.b64encode(hashlib.md5(q.body).digest()).decode()
                q.headers = [(n, md5 if n == "content-md5" and len(q.body) else v)
                             for n, v in q.headers]
        elif kind == "header" and q.headers:
            i = r.randrange(len(q.headers))
            n, v = q.headers[i]
            if r.random() < 0.8:
                v = damage_text(r, v).replace("\r", "").replace("\n", "")[:4000]
                q.headers[i] = (n, v)
            elif r.random() < 0.5:
                del q.headers[i]
            else:
                q.headers.append((n, v))
        elif kind == "query" and q.query:
            i = r.randrange(len(q.query))
            k, v = q.query[i]
            if r.random() < 0.7:
                q.query[i] = (k, damage_text(r, v)[:4000])
            elif r.random() < 0.5:
                q.query[i] = (damage_text(r, k)[:100], v)
            else:
                q.query.append(r.choice(q.query))
        elif kind == "path":
            bucket, _, key = q.path[1:].partition("/")
            q.path = "/%s/%s" % (bucket, damage_text(r, key or "a")[:3000])
        elif kind == "method":
            q.method = r.choice(["GET", "PUT", "POST", "DELETE", "HEAD", "OPTIONS", "PATCH"])
    return q


def ask(port, request):
    status, body = send(port, request.wire())
    return status, body


def prepare(port):
    for name, headers in (("keep", []), ("fuzz", []),
                          ("held", [("x-amz-bucket-object-lock-enabled", "true")])):
        status, body = ask(port, Request("PUT", "/" + name, headers=headers))
        assert status in (200, 409), (name, status, body)
    for path in ("/keep/canary", "/fuzz/a"):
        status, body = ask(port, Request("PUT", path, body=CANARY))
        assert status == 200, (path, status, body)
    status, body = ask(port, Request("POST", "/fuzz/m", [("uploads", "")]))
    assert status == 200, (status, body)
    return body.split(b"<UploadId>")[1].split(b"<")[0].decode()


def names_other(request):
    """Whether damage may have turned the request against the canary."""
    source = urllib.parse.unquote(dict(request.headers).get("x-amz-copy-source", ""))
    return request.path.startswith("/keep") or "keep" in source


def main():
    binary = os.path.abspath(sys.argv[1])
    total = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else random.randrange(1 << 30)
    print("seed", seed)
    r = random.Random(seed)
    data = tempfile.mkdtemp(prefix="girnel-fuzz-")
    server = Server(binary, data)
    statuses = {}
    restarts = 0
    last = None
    try:
        upload = prepare(server.port)
        good = seeds(upload)
        # The starting points must be good, or their damage tests little.
        for q in good:
            status, body = ask(server.port, q)
            assert status is not None and (status < 400 or status in (404, 409, 412)
                                           or b"EntityTooSmall" in body), (
                q.method, q.path, q.query, status, body)
        for n in range(1, total + 1):
            # Whether the request arrives as it was written.
            whole = True
            if r.random() < 0.15:
                wire = last = form(r, "fuzz")
                whole = False       # its length may not be that of its parts
            else:
                q = r.choice(good)
                if r.random() < 0.9:
                    q = mutate(r, q)
                if names_other(q):
                    continue
                how = "query" if r.random() < 0.08 else "header"
                wire = last = q.wire(how)
                if r.random() < 0.08:
                    # Damage that the signature does not cover.
                    wire = last = damage(r, wire)
                    whole = False
                    if b"keep" in wire:
                        continue
            status, body = send(server.port, wire, whole)
            statuses[status] = statuses.get(status, 0) + 1
            # Only a request broken on the way may go without an answer.
            assert status is not None or not whole, "no answer"
            # 501 says that something is not implemented.
            assert status is None or status < 500 or status == 501, (status, body)
            if n % (total // 10 or 1) == 0 or n == total:
                status, body = ask(server.port, Request("GET", "/keep/canary"))
                assert (status, body) == (200, CANARY), ("canary", status)
                log = server.stop()
                assert "panicked" not in log and "damaged" not in log and "skipping" not in log \
                    and "I/O error" not in log, log[-3000:]
                scrubbed = subprocess.run([binary, "scrub", data], capture_output=True, text=True)
                assert scrubbed.returncode == 0, scrubbed.stdout + scrubbed.stderr
                server = Server(binary, data)
                restarts += 1
                # Damaged requests may have ended the upload or removed things.
                upload = prepare(server.port)
                good = seeds(upload)
        print("answers:", ", ".join("%s %d" % (k or "none", v)
                                    for k, v in sorted(statuses.items(), key=lambda i: i[0] or 0)))
        print("fuzz test: ok, %d requests, %d restarts" % (sum(statuses.values()), restarts))
    except BaseException:
        if last is not None:
            print("last request:", last[:3000])
        print("server log:", server.stop()[-3000:])
        raise
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
