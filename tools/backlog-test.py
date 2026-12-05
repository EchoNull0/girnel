#!/usr/bin/env python3
"""Checks how many connections can wait for a girnel server to accept them.

usage: backlog-test.py PATH-TO-GIRNEL

The server is frozen (SIGSTOP), so that it accepts nothing, and many clients
connect at once: as many as it asks to have waiting, or the system allows, must
get through. Resumed, it must answer every one of those.
"""
import os, resource, selectors, signal, socket, subprocess, sys, tempfile, time

ENV = dict(os.environ, GIRNEL_ACCESS_KEY="testkey", GIRNEL_SECRET_KEY="testsecret")
CLIENTS = 600  # fewer than the server asks for (1024), many more than 128


def somaxconn():
    try:
        if sys.platform == "linux":
            with open("/proc/sys/net/core/somaxconn") as f:
                return int(f.read())
        return int(subprocess.check_output(
            ["/usr/sbin/sysctl", "-n", "kern.ipc.somaxconn"], stderr=subprocess.DEVNULL))
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("cannot read the system's limit; assuming 128")
        return 128


def start(binary, data, log):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    process = subprocess.Popen(
        [binary, "serve", data, "--listen", "127.0.0.1:%d" % port], env=ENV,
        stdout=log, stderr=log)
    for _ in range(400):
        log.seek(0)
        if b"listening on" in log.read():
            return process, port
        if process.poll() is not None:
            break
        time.sleep(0.05)
    process.kill()
    log.seek(0)
    raise SystemExit("server did not start: %r" % log.read())


def connect(port, within):
    """Tries CLIENTS connections at once and returns those that got through."""
    waiting, through = selectors.DefaultSelector(), []
    for _ in range(CLIENTS):
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex(("127.0.0.1", port))
        waiting.register(s, selectors.EVENT_WRITE)
    end = time.time() + within
    while waiting.get_map() and time.time() < end:
        for key, _ in waiting.select(timeout=0.1):
            s = key.fileobj
            waiting.unregister(s)
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                through.append(s)
            else:
                s.close()
    for key in list(waiting.get_map().values()):
        key.fileobj.close()
    waiting.close()
    return through


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = CLIENTS + 100
    if hard != resource.RLIM_INFINITY:
        wanted = min(wanted, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    expected = min(CLIENTS, somaxconn())
    with tempfile.TemporaryDirectory() as data, tempfile.TemporaryFile() as log:
        process, port = start(os.path.abspath(sys.argv[1]), data, log)
        try:
            process.send_signal(signal.SIGSTOP)
            through = connect(port, 5)
            process.send_signal(signal.SIGCONT)
            print("%d of %d connections got through to a frozen server (at least %d expected)"
                  % (len(through), CLIENTS, expected))
            assert len(through) >= expected, "too few could wait"
            for s in through:
                s.settimeout(30)
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            for s in through:
                answer = s.recv(64)
                assert answer.startswith(b"HTTP/1.1 403"), answer
                s.close()
            assert process.poll() is None, "the server ended"
        finally:
            process.kill()
            process.wait()
    print("ok")


main()
