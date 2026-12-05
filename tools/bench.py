#!/usr/bin/env python3
"""Measures Girnel and other single-node S3 servers with MinIO's warp, alike.

    python3 tools/bench.py WORKDIR OUT.json --warp PATH --girnel PATH \\
        [--versitygw PATH] [--weed PATH] [--only NAME,...] [--seconds N] [--rounds N]

Every run starts a server on an empty directory under WORKDIR, loads it over
loopback and removes the directory. Client and server share the machine, and
objects read back are usually still in the page cache, so this compares the
server software more than the disk. Servers differ in what they flush before
answering; each configuration says which it is, and only those that flush are
comparable for writes.

A server's peak memory and CPU time come from wait4() when it is stopped.
"""
import argparse, json, os, platform, re, shutil, signal, socket, subprocess, sys, time

ACCESS, SECRET = "benchaccess", "benchsecret0123456789"
PORT = 9400
WEED_PORTS = {"master": 9410, "volume": 9420, "filer": 9430}
# size: objects uploaded before reading
SIZES = {"4KiB": 1000, "1MiB": 300, "64MiB": 24}


def configurations(a):
    def girnel(data):
        return [a.girnel, "serve", data, "--listen", f"127.0.0.1:{PORT}"]

    def versity(extra):
        def command(data):
            return [a.versitygw, "--port", f"127.0.0.1:{PORT}", "-a", ACCESS, "-s", SECRET,
                    "--quiet", "--keep-alive", "posix", *extra, data]
        return command

    def weed(data):
        config = data + ".s3.json"
        with open(config, "w") as f:
            json.dump({"identities": [{"name": "bench",
                                       "credentials": [{"accessKey": ACCESS, "secretKey": SECRET}],
                                       "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}, f)
        ports = [f"-{k}.port={v}" for k, v in WEED_PORTS.items()]
        return [a.weed, "server", f"-dir={data}", "-ip=127.0.0.1", "-ip.bind=127.0.0.1",
                "-master.telemetry=false", "-volume.max=0", "-master.volumeSizeLimitMB=1024",
                "-grpc.localSocketDir=",
                "-filer", "-s3", f"-s3.port={PORT}", f"-s3.config={config}",
                "-s3.port.iceberg=0", *ports]

    def weed_fsync():
        line = "fs.configure -locationPrefix=/buckets/ -fsync=true -apply\n"
        out = subprocess.run([a.weed, "shell", f"-master=127.0.0.1:{WEED_PORTS['master']}",
                              f"-filer=127.0.0.1:{WEED_PORTS['filer']}"],
                             input=line, capture_output=True, text=True, timeout=60)
        text = out.stdout + out.stderr
        if out.returncode or not re.search(r'"fsync":\s*true', text):
            raise RuntimeError("could not turn fsync on:\n" + text)

    found = {"girnel": (girnel, None, "flushes")}
    if a.versitygw:
        found["versitygw"] = (versity([]), None, "does not flush")
        found["versitygw-fsync"] = (versity(["--fsync"]), None, "flushes")
    if a.weed:
        found["seaweedfs"] = (weed, None, "does not flush")
        found["seaweedfs-fsync"] = (weed, weed_fsync, "flushes (fs.configure -fsync)")
    return found


def answering(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            return s.recv(16).startswith(b"HTTP/")
    except OSError:
        return False


class Server:
    def __init__(self, work, command, after):
        if answering(PORT):
            raise RuntimeError(f"something already answers on port {PORT}")
        self.data = os.path.join(work, "data")
        shutil.rmtree(self.data, ignore_errors=True)
        os.makedirs(self.data)
        self.log = open(os.path.join(work, "server.log"), "ab")
        env = dict(os.environ, GIRNEL_ACCESS_KEY=ACCESS, GIRNEL_SECRET_KEY=SECRET)
        self.process = subprocess.Popen(command(self.data), stdout=self.log, stderr=self.log,
                                        env=env, cwd=work)
        self.used = self.usage = None
        try:
            until = time.time() + 90
            while not answering(PORT):
                if self.reaped() or time.time() > until:
                    raise RuntimeError("the server did not start; see server.log")
                time.sleep(0.2)
            if "-filer" in command(self.data):
                time.sleep(8)  # the gateway answers before volumes can be assigned
            if after:
                after()
                time.sleep(3)
        except BaseException:
            self.stop()
            raise

    def reaped(self):
        """Whether the process has ended; keeps what it used."""
        if self.usage is None:
            # Not Popen.poll(), which would reap it and lose the usage.
            pid, status, usage = os.wait4(self.process.pid, os.WNOHANG)
            if pid:
                self.usage = usage
                self.process.returncode = os.waitstatus_to_exitcode(status)
        return self.usage is not None

    def stop(self):
        if self.used is None:
            if not self.reaped():
                os.kill(self.process.pid, signal.SIGTERM)
            until = time.time() + 30
            while not self.reaped():
                if time.time() > until:
                    os.kill(self.process.pid, signal.SIGKILL)
                time.sleep(0.1)
            usage = self.usage
            scale = 1 if platform.system() == "Darwin" else 1024
            self.used = {"peak_rss_mib": round(usage.ru_maxrss * scale / 2**20, 1),
                         "cpu_s": round(usage.ru_utime + usage.ru_stime, 2)}
            self.log.close()
            shutil.rmtree(self.data, ignore_errors=True)
        return self.used


UNITS = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}


def parse(text, op):
    """The totals warp printed for `op`."""
    section = text[text.index(f"Report: {op}."):]
    section = section.split("\nReport: ")[0]
    rate = re.search(r"Average: ([\d.]+) ?(B|KiB|MiB|GiB)/s, ([\d.]+) obj/s", section)
    result = {"mib_s": round(float(rate[1]) * UNITS[rate[2]], 3), "obj_s": float(rate[3])}
    for name, label in (("p50", "50%"), ("p99", "99%")):
        found = re.search(rf"Reqs:.*?{label}: ([\d.]+)(ms|s|µs)", section)
        if found:
            result[name + "_ms"] = float(found[1]) * {"ms": 1, "s": 1000, "µs": 0.001}[found[2]]
    errors = re.search(r"Errors:\s*(\d+)", text)
    result["errors"] = int(errors[1]) if errors else 0
    return result


def run(a, work, command, after, op, size):
    server = Server(work, command, after)
    try:
        argv = [a.warp, op, "--host", f"127.0.0.1:{PORT}", "--access-key", ACCESS,
                "--secret-key", SECRET, "--obj.size", size, "--duration", f"{a.seconds}s",
                "--concurrent", str(a.concurrent), "--no-color", "--noclear",
                "--benchdata", os.path.join(work, "warp")]
        if op == "get":
            argv += ["--objects", str(SIZES[size])]
        out = subprocess.run(argv, capture_output=True, text=True, timeout=a.seconds + 400, cwd=work)
        with open(os.path.join(work, "warp.log"), "a") as f:
            f.write(f"== {' '.join(argv[1:2])} {size}\n{out.stdout}{out.stderr}\n")
        if out.returncode:
            raise RuntimeError(f"warp failed: {(out.stdout + out.stderr)[-1500:]}")
        result = parse(out.stdout, op.upper())
    finally:
        used = server.stop()
    result.update(used)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work")
    p.add_argument("out")
    p.add_argument("--warp", required=True)
    p.add_argument("--girnel", required=True)
    p.add_argument("--versitygw")
    p.add_argument("--weed")
    p.add_argument("--only")
    p.add_argument("--sizes", default=",".join(SIZES))
    p.add_argument("--ops", default="put,get")
    p.add_argument("--seconds", type=int, default=20)
    p.add_argument("--concurrent", type=int, default=16)
    p.add_argument("--rounds", type=int, default=1)
    p.add_argument("--idle", type=int, default=60)
    a = p.parse_args()
    for name in ("warp", "girnel", "versitygw", "weed"):
        if getattr(a, name):
            setattr(a, name, os.path.abspath(getattr(a, name)))
    chosen = configurations(a)
    if a.only:
        chosen = {n: chosen[n] for n in a.only.split(",")}
    results = {"seconds": a.seconds, "concurrent": a.concurrent, "runs": []}

    def keep():
        with open(a.out, "w") as f:
            json.dump(results, f, indent=1)

    failed = False
    for turn in range(a.rounds):
        for name, (command, after, flushing) in chosen.items():
            work = os.path.abspath(os.path.join(a.work, name))
            os.makedirs(work, exist_ok=True)
            todo = [(op, size) for size in a.sizes.split(",") for op in a.ops.split(",")]
            if turn == 0 and a.idle:
                todo.insert(0, ("idle", ""))
            for op, size in todo:
                row = {"server": name, "flushing": flushing, "op": op, "size": size, "round": turn}
                try:
                    if op == "idle":
                        server = Server(work, command, after)
                        time.sleep(a.idle)
                        row.update(server.stop(), idle_s=a.idle)
                    else:
                        row.update(run(a, work, command, after, op, size))
                except Exception as e:
                    failed = True
                    row["failed"] = str(e)
                results["runs"].append(row)
                keep()
                print(json.dumps(row), flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
