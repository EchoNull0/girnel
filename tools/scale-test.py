#!/usr/bin/env python3
"""Serves a data directory with many objects and measures what that costs.

usage: scale-test.py PATH-TO-GIRNEL [OBJECTS] [--dir DIR]             (needs boto3)

The object files are written by this script, in the on-disk format and without
flushes, as uploading a million objects would take hours. The server then has to
start on them, list exactly their keys, page by page and rolled up by a
delimiter, answer other requests meanwhile, stop, and pass a scrub. Times and
memory are printed. Runs on Linux and macOS.
"""
import argparse, hashlib, importlib.util, multiprocessing, os, shutil, struct
import signal, subprocess, sys, tempfile, time

spec = importlib.util.spec_from_file_location(
    "soak", os.path.join(os.path.dirname(os.path.abspath(__file__)), "soak-test.py"))
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)

BUCKET = "scale"
GROUPS = 1000
DATA = b"x" * 100
MODIFIED = 1_790_000_000_000
# Resident memory the index may take per object, with keys of 12 bytes.
PER_OBJECT = 500


def key(i):
    return "d%03d/f%07d" % (i % GROUPS, i)


def object_file(name):
    def text(s):
        return struct.pack("<I", len(s)) + s

    meta = b"".join((
        text(name.encode()), struct.pack("<QQ", len(DATA), MODIFIED),
        hashlib.md5(DATA).digest(), hashlib.sha256(DATA).digest(),
        struct.pack("<I", 1), text(b"content-type"), text(b"text/plain"),
        struct.pack("<I", 0)))
    return DATA + meta + struct.pack("<I", len(meta)) + hashlib.sha256(meta).digest() + b"GIRNEL02"


def generate(directory, count):
    for i in range(count):
        name = key(i)
        with open(os.path.join(directory, hashlib.sha256(name.encode()).hexdigest()), "xb") as f:
            f.write(object_file(name))


def start(binary, data):
    """A server, and the seconds until it listened."""
    began = time.monotonic()
    server = Patient(binary, data)
    return server, time.monotonic() - began


class Patient(soak.Server):
    """A server that is given longer to start."""

    def __init__(self, binary, data):
        with soak.socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [binary, "serve", data, "--listen", "127.0.0.1:%d" % self.port], env=soak.ENV,
            stdout=self.log, stderr=self.log)
        deadline = time.monotonic() + 900
        while time.monotonic() < deadline:
            with soak.socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            if self.process.poll() is not None:
                break
            time.sleep(0.02)
        raise SystemExit("server did not start: " + self.said())


def pages(client, **options):
    """Every page of a listing, with the seconds each took."""
    token = None
    while True:
        more = {"ContinuationToken": token} if token else {}
        began = time.monotonic()
        page = client.list_objects_v2(Bucket=BUCKET, **options, **more)
        yield page, time.monotonic() - began
        if not page["IsTruncated"]:
            return
        token = page["NextContinuationToken"]


def percentile(values, share):
    values = sorted(values)
    return values[min(len(values) - 1, int(share * len(values)))]


def probe(port, count, stop, results):
    """Reads and writes single objects until told to stop. A process of its own,
    so that its times are not those of waiting for the listing's interpreter."""
    gets, puts = [], []
    try:
        client = connect(port)
        i = 0
        while not stop.is_set() and i < 100_000:
            began = time.monotonic()
            body = client.get_object(Bucket=BUCKET, Key=key(i * 7919 % count))["Body"].read()
            gets.append(time.monotonic() - began)
            assert body == DATA
            began = time.monotonic()
            client.put_object(Bucket=BUCKET, Key="zz-probe", Body=DATA)
            puts.append(time.monotonic() - began)
            i += 1
        results.put((gets, puts, None))
    except Exception as e:
        results.put((gets, puts, repr(e)))


def connect(port):
    server = soak.Server.__new__(soak.Server)
    server.port = port
    return server.client()


class Probe:
    def __init__(self, port, count):
        context = multiprocessing.get_context("spawn")
        self.stop, self.results = context.Event(), context.Queue()
        self.process = context.Process(target=probe, args=(port, count, self.stop, self.results),
                                       daemon=True)
        self.process.start()
        time.sleep(2)           # to be under way

    def end(self, what):
        self.stop.set()
        gets, puts, failure = self.results.get(timeout=120)
        self.process.join()
        assert failure is None, failure
        for name, values in (("get", gets), ("put", puts)):
            print("%s %s: %d, median %.1f ms, 99th %.1f ms, slowest %.1f ms"
                  % (name, what, len(values), 1000 * percentile(values, 0.5),
                     1000 * percentile(values, 0.99), 1000 * max(values)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("objects", nargs="?", type=int, default=100_000)
    parser.add_argument("--dir", help="where to put the data directory")
    args = parser.parse_args()
    binary, count = os.path.abspath(args.binary), args.objects
    assert count >= 2 * GROUPS
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    work = tempfile.mkdtemp(prefix="girnel-scale-", dir=args.dir)
    print("working in", work, flush=True)
    server = None
    try:
        data = os.path.join(work, "data")
        server, _ = start(binary, data)
        server.client().create_bucket(Bucket=BUCKET)
        empty = soak.holdings(server.process.pid)[0]
        server.stop()

        began = time.monotonic()
        generate(os.path.join(data, "buckets", BUCKET, "objects"), count)
        os.sync()
        print("%d objects written in %.1f s" % (count, time.monotonic() - began), flush=True)

        for attempt in (1, 2):
            server, seconds = start(binary, data)
            print("start %d: listening after %.2f s" % (attempt, seconds), flush=True)
            assert "skipping" not in server.said(), server.said()
            if attempt == 1:
                server.stop()
        loaded = soak.holdings(server.process.pid)[0]
        each = (loaded - empty) / count
        print("resident memory: %.1f MiB empty, %.1f MiB loaded, %.0f bytes an object"
              % (empty / soak.MIB, loaded / soak.MIB, each))
        assert each < PER_OBJECT, "the index takes too much memory"

        client = server.client()
        alone = Probe(server.port, count)
        time.sleep(3)
        alone.end("alone")
        beside = Probe(server.port, count)
        keys, times = [], []
        began = time.monotonic()
        for page, seconds in pages(client):
            keys.extend(o["Key"] for o in page.get("Contents", ()))
            times.append(seconds)
        whole = time.monotonic() - began
        beside.end("beside the listing")
        if keys and keys[-1] == "zz-probe":
            keys.pop()
        assert keys == sorted(key(i) for i in range(count)), "the listing is not the keys"
        print("full listing: %d pages in %.1f s; a page median %.1f ms, slowest %.1f ms"
              % (len(times), whole, 1000 * percentile(times, 0.5), 1000 * max(times)))
        client.delete_object(Bucket=BUCKET, Key="zz-probe")

        groups, times = [], []
        for page, seconds in pages(client, Delimiter="/"):
            groups.extend(p["Prefix"] for p in page.get("CommonPrefixes", ()))
            assert not page.get("Contents")
            times.append(seconds)
        assert groups == ["d%03d/" % i for i in range(GROUPS)]
        print("rolled up by '/': %d prefixes in %.2f s" % (len(groups), sum(times)))

        one = []
        for page, seconds in pages(client, Prefix="d007/"):
            one.extend(o["Key"] for o in page.get("Contents", ()))
        assert one == [key(i) for i in range(7, count, GROUPS)]

        server.stop()
        began = time.monotonic()
        done = subprocess.run([binary, "scrub", data], capture_output=True, text=True)
        print("scrub: %.1f s; %s" % (time.monotonic() - began, done.stdout.strip()))
        assert done.returncode == 0, done.stdout + done.stderr
        assert done.stdout.startswith("checked %d objects" % count), done.stdout
        print("ok")
    finally:
        if server is not None and server.process.poll() is None:
            server.stop()
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
