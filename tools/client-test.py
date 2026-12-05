#!/usr/bin/env python3
"""A girnel binary used by programs people use: rclone and restic.

usage: client-test.py PATH-TO-GIRNEL PATH-TO-RCLONE PATH-TO-RESTIC
"""
import filecmp, json, os, random, shutil, socket, subprocess, sys, tempfile, time
import urllib.request

# Nothing of the machine's own settings or proxies reaches the programs.
PLAIN = {k: v for k, v in os.environ.items()
         if not k.lower().endswith("_proxy") and not k.startswith(("RCLONE_", "RESTIC_", "AWS_"))}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, binary, data):
        self.binary, self.data, self.port = binary, data, free_port()
        self.start()

    def start(self):
        env = dict(PLAIN, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
        self.proc = subprocess.Popen(
            [self.binary, "serve", self.data, "--listen", "127.0.0.1:%d" % self.port], env=env)
        for _ in range(200):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        self.stop()
        raise SystemExit("server did not start")

    def stop(self):
        self.proc.kill()
        self.proc.wait()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port


def run(args, env, fails=False):
    p = subprocess.run(args, env=env, capture_output=True, timeout=300)
    if (p.returncode != 0) != fails:
        sys.stderr.write(p.stderr.decode(errors="replace")[-4000:])
        raise AssertionError("exit %d: %s" % (p.returncode, " ".join(args[1:])))
    return p.stdout


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def make_tree(root):
    r = random.Random(1)
    names = ["plain.txt", "empty", "with space.txt", "plus+and%25percent", "q?uestion#hash",
             "amp&=;,.txt", "quote'\"<>.xml", "한글/파일 이름.txt", "café/ß.bin", "emoji 🌾",
             "a/b/c/d/e/f/deep", "trailing space ", " leading", "dot./..dots", "back\\slash",
             "tab\there", "~tilde!*()[]{}", "$dollar@at:colon", "line\nbreak", "x" * 200]
    for i, name in enumerate(names):
        write(os.path.join(root, name), b"" if name == "empty" else r.randbytes(100 + i))
    for i in range(1100):  # more than one page of a listing
        write(os.path.join(root, "many", "%04d" % i), b"%d" % i)
    write(os.path.join(root, "big.bin"), r.randbytes(23 << 20))  # in parts
    return root


def same_tree(a, b):
    def files(root):
        found = {}
        for folder, _, names in os.walk(root):
            for name in names:
                path = os.path.join(folder, name)
                found[os.path.relpath(path, root)] = path
        return found
    left, right = files(a), files(b)
    assert left.keys() == right.keys(), (left.keys() ^ right.keys())
    for name in left:
        assert filecmp.cmp(left[name], right[name], shallow=False), name


def rclone_test(server, rclone, work, provider):
    env = dict(PLAIN, HOME=work, RCLONE_CONFIG=os.devnull,
               RCLONE_CONFIG_G_TYPE="s3", RCLONE_CONFIG_G_PROVIDER=provider,
               RCLONE_CONFIG_G_ENDPOINT=server.url, RCLONE_CONFIG_G_REGION="us-east-1",
               RCLONE_CONFIG_G_ACCESS_KEY_ID="testkey",
               RCLONE_CONFIG_G_SECRET_ACCESS_KEY="testsecret",
               RCLONE_CONFIG_G_FORCE_PATH_STYLE="true")

    if provider == "AWS":
        # Over plain HTTP rclone cannot hash what it streams, and gives up
        # before sending anything.
        env["RCLONE_CONFIG_G_USE_UNSIGNED_PAYLOAD"] = "true"

    def rc(*args, **kw):
        return run([rclone, "--retries", "1", "--low-level-retries", "1",
                    "--s3-upload-cutoff", "8M", "--s3-chunk-size", "5M", *args], env, **kw)

    bucket = "g:rclone-" + provider.lower()
    src = make_tree(os.path.join(work, "src"))
    rc("mkdir", bucket)
    rc("sync", src, bucket + "/tree")
    rc("check", src, bucket + "/tree")
    rc("check", "--download", src, bucket + "/tree")
    # Nothing to do the second time: sizes, hashes and times came back as sent.
    again = run([rclone, "sync", "--stats-one-line", "--use-json-log", "-v",
                 src, bucket + "/tree"], env)
    assert not again, again
    listed = json.loads(rc("lsjson", "-R", "--files-only", bucket + "/tree"))
    sizes = sorted(os.path.getsize(os.path.join(f, n)) for f, _, names in os.walk(src) for n in names)
    assert sorted(item["Size"] for item in listed) == sizes
    # Copies and moves made by the server, the large file in parts.
    rc("copy", "--s3-copy-cutoff", "5M", bucket + "/tree", bucket + "/second")
    rc("check", "--download", src, bucket + "/second")
    rc("moveto", bucket + "/second/big.bin", bucket + "/moved/big.bin")
    rc("move", bucket + "/second", bucket + "/moved")
    out = os.path.join(work, "out")
    rc("copy", "--multi-thread-cutoff", "4M", "--multi-thread-streams", "4",
       bucket + "/moved", out)
    same_tree(src, out)
    # A part of a file, and a link that needs no credentials.
    with open(os.path.join(src, "big.bin"), "rb") as f:
        whole = f.read()
    assert rc("cat", "--offset", "9000000", "--count", "100",
              bucket + "/tree/big.bin") == whole[9000000:9000100]
    link = rc("link", "--expire", "5m", bucket + "/tree/한글/파일 이름.txt").decode().strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(link, timeout=20) as answer, \
            open(os.path.join(src, "한글/파일 이름.txt"), "rb") as f:
        assert answer.read() == f.read()
    # A stream of unknown length.
    p = subprocess.run([rclone, "rcat", "--streaming-upload-cutoff", "1M", "--s3-chunk-size",
                        "5M", bucket + "/stream"], input=whole, env=env,
                       capture_output=True, timeout=300)
    assert p.returncode == 0, p.stderr
    assert rc("cat", bucket + "/stream") == whole
    # Versions: what is overwritten and deleted can still be listed and read.
    rc("backend", "versioning", bucket, "Enabled")
    one = os.path.join(work, "one")
    for text in (b"first", b"second!"):
        write(one, text)
        rc("copyto", one, bucket + "/versioned")
        time.sleep(0.05)
    rc("deletefile", bucket + "/versioned")
    old = json.loads(rc("lsjson", "--s3-versions", "--include", "versioned*", bucket))
    assert sorted(i["Size"] for i in old if not i["IsDir"]) == [5, 7], old
    first = next(i["Path"] for i in old if not i["IsDir"] and i["Size"] == 5)
    assert rc("--s3-versions", "cat", bucket + "/" + first) == b"first"
    rc("backend", "cleanup-hidden", bucket)
    rc("purge", bucket)
    assert bucket[2:] not in rc("lsd", "g:").decode()
    shutil.rmtree(src)
    shutil.rmtree(out)


def restic_test(server, restic, work):
    env = dict(PLAIN, HOME=work, RESTIC_PASSWORD="test",
               RESTIC_CACHE_DIR=os.path.join(work, "cache"),
               RESTIC_REPOSITORY="s3:%s/restic" % server.url,
               AWS_ACCESS_KEY_ID="testkey", AWS_SECRET_ACCESS_KEY="testsecret",
               AWS_DEFAULT_REGION="us-east-1")

    def rs(*args, **kw):
        return run([restic, "-o", "s3.bucket-lookup=path", *args], env, **kw)

    src = make_tree(os.path.join(work, "src"))
    rs("init")
    rs("backup", "--pack-size", "8", src)
    r = random.Random(2)
    write(os.path.join(src, "big.bin"), r.randbytes(40 << 20))
    rs("backup", "--pack-size", "8", src)
    rs("check", "--read-data")

    def restored(name):
        out = os.path.join(work, name)
        rs("restore", "latest", "--target", out)
        same_tree(src, out + src)
        shutil.rmtree(out)

    restored("out")
    rs("forget", "--keep-last", "1", "--prune")
    rs("check", "--read-data")
    # The server is killed under a backup and comes back; the backup run again
    # completes, and nothing that was acknowledged before is damaged.
    write(os.path.join(src, "huge.bin"), r.randbytes(200 << 20))
    busy = subprocess.Popen(
        [restic, "-o", "s3.bucket-lookup=path", "backup", "--limit-upload", "40000", src],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    assert busy.poll() is None, "the backup was over before the server could be killed"
    server.stop()
    busy.kill()
    busy.wait()
    server.start()
    rs("unlock", "--remove-all")
    rs("backup", src)
    rs("check", "--read-data")
    restored("out2")
    shutil.rmtree(src)


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    binary, rclone, restic = (os.path.abspath(p) for p in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="girnel-clients-") as root:
        data = os.path.join(root, "data")
        server = Server(binary, data)
        try:
            for provider in ("Other", "AWS"):
                work = os.path.join(root, provider)
                os.makedirs(work)
                rclone_test(server, rclone, work, provider)
                print("rclone as %s: ok" % provider, flush=True)
            work = os.path.join(root, "restic")
            os.makedirs(work)
            restic_test(server, restic, work)
            print("restic: ok", flush=True)
        finally:
            server.stop()
        run([binary, "scrub", data], PLAIN)
        print("scrub: ok")


main()
