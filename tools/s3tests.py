#!/usr/bin/env python3
"""Run ceph/s3-tests against an S3 server and summarize the results.

usage: s3tests.py PORT OUTDIR -- SERVER_COMMAND...
Starts the server, runs test_s3.py, stops the server.
S3TESTS_DIR, S3TESTS_PYTHON: the suite and the interpreter to run it with.
PYTEST_ARGS: extra pytest arguments separated by "|", e.g. "-k|bucket_list".
"""
import collections, os, re, socket, subprocess, sys, time
import xml.etree.ElementTree as ET

# A checkout of https://github.com/ceph/s3-tests (baseline: commit 5b39871) and
# a Python that has its requirements and pytest-timeout installed.
SUITE = os.environ.get("S3TESTS_DIR", "build/s3-tests")
PYTHON = os.environ.get("S3TESTS_PYTHON", sys.executable)


def config(port, out):
    text = open(SUITE + "/s3tests.conf.SAMPLE").read()
    text = text.replace("port = 8000", "port = %d" % port, 1)
    text = text.replace("yournamehere-{random}-", "t-{random}-")
    # Girnel has one set of credentials: every test user gets the main ones, so
    # tests about separate users and permissions are expected to fail.
    main = text.split("[s3 main]")[1].split("[s3 alt]")[0]
    for name in ("access_key", "secret_key"):
        value = re.search(r"^%s = (.*)$" % name, main, re.M).group(1)
        text = re.sub(r"^%s = .*$" % name, lambda m: "%s = %s" % (name, value), text, flags=re.M)
    # Lifecycle tests: the length of a rule's day, which the server is told too
    # (--test-lifecycle-day 2). The tests of the x-amz-expiration header expect
    # real days and fail on such a server.
    text, n = re.subn(r"^#lc_debug_interval = .*$", "lc_debug_interval = 2", text, flags=re.M)
    assert n == 1
    path = os.path.join(out, "s3tests.conf")
    open(path, "w").write(text)
    return path


def summarize(xml):
    counts, failed = collections.Counter(), []
    for case in ET.parse(xml).iter("testcase"):
        kinds = [c.tag for c in case if c.tag in ("failure", "error", "skipped")]
        kind = kinds[0] if kinds else "passed"
        counts[kind] += 1
        if kind in ("failure", "error"):
            failed.append(case.get("name"))
    return counts, failed


def main():
    port, out = int(sys.argv[1]), os.path.abspath(sys.argv[2])
    server = sys.argv[sys.argv.index("--") + 1:]
    os.makedirs(out, exist_ok=True)
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            sys.exit("port %d already in use" % port)
    log = open(os.path.join(out, "server.log"), "w")
    proc = subprocess.Popen(server, stdout=log, stderr=log)
    try:
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            if proc.poll() is not None:
                sys.exit("server exited, see server.log")
            time.sleep(0.1)
        else:
            sys.exit("server did not listen")
        xml = os.path.join(out, "result.xml")
        if os.path.exists(xml):
            os.remove(xml)
        env = dict(os.environ, S3TEST_CONF=config(port, out), PYTHONDONTWRITEBYTECODE="1",
                   NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1")
        with open(os.path.join(out, "pytest.log"), "w") as plog:
            subprocess.run([PYTHON, "-m", "pytest", "s3tests/functional/test_s3.py", "-q",
                            "-p", "no:cacheprovider", "--timeout=40", "--junitxml=" + xml]
                           + os.environ.get("PYTEST_ARGS", "").split("|") * bool(os.environ.get("PYTEST_ARGS")),
                           cwd=SUITE, env=env, stdout=plog, stderr=plog)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    counts, failed = summarize(xml)
    print(dict(counts))
    open(os.path.join(out, "failed.txt"), "w").write("\n".join(sorted(failed)) + "\n")
    passed = sorted(c.get("name") for c in ET.parse(xml).iter("testcase")
                    if not any(e.tag in ("failure", "error", "skipped") for e in c))
    open(os.path.join(out, "passed.txt"), "w").write("\n".join(passed) + "\n")
    # Anything that used to pass and no longer does is a regression.
    baseline = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s3tests-passing.txt")
    if os.path.exists(baseline) and not os.environ.get("PYTEST_ARGS"):
        lost = sorted(set(open(baseline).read().split()) - set(passed))
        if lost:
            sys.exit("no longer passing: " + " ".join(lost))


if __name__ == "__main__":
    main()
