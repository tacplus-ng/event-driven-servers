"""The children of the external and external-mt MAVIS modules: their end, their stderr and their requests.

Each back-end is a real Python program that the worker starts. It writes its pid to <dir>/pid.<pid> when it starts.
"""

import ctypes
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
import unittest

from tactest import LINUX, DaemonTestCase, Syslog, needs_syslog, prefix, run_in_namespace, syslog_outside, tacacs
from tactest.daemon import STOP_TIMEOUT, alive, sigstop
from test_mavis import BACKEND, CONNECTION_LOG, PERMIT
from test_core_files import ptrace_scope
from test_mavis_backend_fds import HAS_MT
from test_mavis_wire import wait_read

# the start of each back-end: writes its pid to <argv[1]>/pid.<pid>; nth: the number of this child (1, 2, ...)
START = r"""
import os, struct, sys, time
d = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else ""
pid = os.getpid()
with open(os.path.join(d, "new.%d" % pid), "w") as f:
    f.write(str(pid))
os.rename(os.path.join(d, "new.%d" % pid), os.path.join(d, "pid.%d" % pid))
nth = len([n for n in os.listdir(d) if n.startswith("pid.")])

def wait_for(name, timeout=30):
    deadline = time.monotonic() + timeout
    while not os.path.exists(os.path.join(d, name)):
        if time.monotonic() > deadline:
            os._exit(1)
        time.sleep(0.01)

def children():
    return len([n for n in os.listdir(d) if n.startswith("pid.")])

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

def mt_request():
    magic, length, _ = struct.unpack("!III", exact(12))
    return dict(line.split(b" ", 1) for line in exact(length).split(b"\n") if line)

def plain_request():
    lines = []
    for line in sys.stdin.buffer:
        if line == b"=\n":
            return dict(line.split(b" ", 1) for line in lines if line)
        lines.append(line.rstrip(b"\n"))
    sys.exit(0)

def encode(av):
    return b"".join(b"%s %s\n" % kv for kv in av.items())

def mt_answer(av, result=0):
    body = encode(av)
    os.write(1, struct.pack("!III", 0x4d610001, len(body), result) + body)

def plain_answer(av, result=b"0"):
    os.write(1, encode(av) + b"=" + result + b"\n")
"""

# the first child closes stdout, waits for the next child, writes a stderr line and exits; the next child answers ACK
STDERR_AFTER_STDOUT = START + r"""
request, answer = (mt_request, mt_answer) if mode == "mt" else (plain_request, plain_answer)
if nth == 1:
    os.close(1)
    deadline = time.monotonic() + 30
    while children() < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    os.write(2, b"line after the end of stdout\n")
    os._exit(0)
while True:
    av = request()
    av[b"6"] = b"ACK"
    answer(av)
"""

# external-mt: the first child answers ACK, closes stdout and reads stdin to its end; the next child answers ACK
CLOSES_STDOUT_MT = START + r"""
av = mt_request()
av[b"6"] = b"ACK"
mt_answer(av)
if nth == 1:
    os.close(1)
    while os.read(0, 4096):
        pass
    os._exit(0)
while True:
    av = mt_request()
    av[b"6"] = b"ACK"
    mt_answer(av)
"""

# answers ACK, closes stdout and runs on without a read of stdin; creates <argv[1]>/closed.<pid>
CLOSES_STDOUT_RUNS_ON = START + r"""
request, answer = (mt_request, mt_answer) if mode == "mt" else (plain_request, plain_answer)
av = request()
av[b"6"] = b"ACK"
answer(av)
os.close(1)
open(os.path.join(d, "closed.%d" % pid), "w").close()
while True:
    time.sleep(1)
"""

# external-mt: each answer in two writes, the header and then the body after 0.3 s
SPLIT_ANSWER_MT = START + r"""
while True:
    av = mt_request()
    av[b"6"] = b"ACK"
    body = encode(av)
    os.write(1, struct.pack("!III", 0x4d610001, len(body), 0))
    time.sleep(0.3)
    os.write(1, body)
"""

# external: answers each request ACK
ACK_PLAIN = START + r"""
while True:
    av = plain_request()
    av[b"6"] = b"ACK"
    plain_answer(av)
"""

# the first child ends at once; later children answer ACK (mode "mt": external-mt, else external)
ENDS_FIRST = START + r"""
if nth == 1:
    os._exit(0)
while True:
    av = mt_request() if mode == "mt" else plain_request()
    av[b"6"] = b"ACK"
    mt_answer(av) if mode == "mt" else plain_answer(av)
"""

# external: answers request n ACK; when the test created <argv[1]>/extra.<n>, answers it 3 times more, 0.1 s apart,
# and creates <argv[1]>/quiet.<n>
ANSWERS_AGAIN_PLAIN = START + r"""
n = 0
while True:
    av = plain_request()
    av[b"6"] = b"ACK"
    plain_answer(av)
    wait_for("extra.%d" % (n + 1))
    for _ in range(3):
        time.sleep(0.1)
        plain_answer(av)
    n += 1
    open(os.path.join(d, "quiet.%d" % n), "w").close()
"""

# answers ACK and ends after the answer
ENDS_AFTER_ANSWER = START + r"""
request, answer = (mt_request, mt_answer) if mode == "mt" else (plain_request, plain_answer)
av = request()
av[b"6"] = b"ACK"
answer(av)
os._exit(0)
"""

# answers ACK, closes stdout, and ends after the end of stdin and the start of the next child: the module takes it as
# ended and forks the next child before it ends, so only the prune of a later retire or periodics() can reap it
ENDS_AFTER_STDIN = START + r"""
request, answer = (mt_request, mt_answer) if mode == "mt" else (plain_request, plain_answer)
av = request()
av[b"6"] = b"ACK"
answer(av)
os.close(1)
while os.read(0, 4096):
    pass
deadline = time.monotonic() + 30
while children() <= nth and time.monotonic() < deadline:
    time.sleep(0.01)
os._exit(0)
"""

# writes "<pid> <user>" to <argv[1]>/journal for each request; the first child ends without an answer when the test
# created <argv[1]>/go, later children answer ACK
JOURNAL = r"""
def journal(av):
    fd = os.open(os.path.join(d, "journal"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    os.write(fd, b"%d %s\n" % (pid, av[b"4"]))
    os.close(fd)
"""
ENDS_WITHOUT_ANSWER_PLAIN = START + JOURNAL + r"""
while True:
    av = plain_request()
    journal(av)
    if nth == 1:
        wait_for("go")
        os._exit(0)
    av[b"6"] = b"ACK"
    plain_answer(av)
"""

# external: holds the request of alice until the test created <argv[1]>/go, answers ACK
HOLDS_ALICE_PLAIN = START + r"""
while True:
    av = plain_request()
    if av.get(b"4") == b"alice":
        open(os.path.join(d, "alice"), "w").close()
        wait_for("go")
    av[b"6"] = b"ACK"
    plain_answer(av)
"""

# answers ACK with the result code that follows "code" in the user name (for example code-1), else 0
CODE_FROM_USER = r"""
def code(av):
    user = av.get(b"4", b"")
    return user[5:] if user.startswith(b"code") else b"0"
"""
CODE_PLAIN = START + CODE_FROM_USER + r"""
while True:
    av = plain_request()
    av[b"6"] = b"ACK"
    plain_answer(av, code(av))
"""
CODE_MT = START + CODE_FROM_USER + r"""
while True:
    av = mt_request()
    av[b"6"] = b"ACK"
    mt_answer(av, int(code(av)) & 0xffffffff)
"""

# external-mt: makes its stdin pipe 4096 bytes long, writes the bytes in it to <argv[1]>/level until the test created
# <argv[1]>/go, then journals and answers ACK each request
SLOW_READER_MT = START + JOURNAL + r"""
import array, fcntl, termios
fcntl.fcntl(0, 1031, 4096)   # F_SETPIPE_SZ
while not os.path.exists(os.path.join(d, "go")):
    n = array.array("i", [0])
    fcntl.ioctl(0, termios.FIONREAD, n)
    with open(os.path.join(d, "level.new"), "w") as f:
        f.write(str(n[0]))
    os.rename(os.path.join(d, "level.new"), os.path.join(d, "level"))
    time.sleep(0.01)
while True:
    av = mt_request()
    journal(av)
    av[b"6"] = b"ACK"
    mt_answer(av)
"""

# external-mt: the first child journals each request and ends when it got the request of carol; the next child
# writes "<bytes in its stdin pipe> <pipe size>" to <argv[1]>/level until the test created <argv[1]>/go, then
# journals and answers ACK each request
ENDS_AT_CAROL_MT = START + JOURNAL + r"""
import array, fcntl, termios
if nth == 1:
    while True:
        av = mt_request()
        journal(av)
        if av.get(b"4") == b"carol":
            os._exit(0)
size = fcntl.fcntl(0, 1032)  # F_GETPIPE_SZ
while not os.path.exists(os.path.join(d, "go")):
    n = array.array("i", [0])
    fcntl.ioctl(0, termios.FIONREAD, n)
    with open(os.path.join(d, "level.new"), "w") as f:
        f.write("%d %d" % (n[0], size))
    os.rename(os.path.join(d, "level.new"), os.path.join(d, "level"))
    time.sleep(0.01)
while True:
    av = mt_request()
    journal(av)
    av[b"6"] = b"ACK"
    mt_answer(av)
"""

# a child of external-mt that ends at once: the module starts children until it throttles
ENDS_AT_ONCE = r"""
echo $$ >> "$1/ended"
"""

# root in a new user namespace with a new pid namespace: the test can choose the next pid (ns_last_pid)
UNSHARE_ROOT_PID = ["unshare", "--user", "--map-root-user", "--pid", "--fork", "--kill-child", "--mount-proc"]
ROOT_PID_NAMESPACE = "TACTEST_ROOT_PID_NAMESPACE"


def cpu_ticks(pid):
    """The user and system time of pid in clock ticks."""
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def pap_start(conn, user, password):
    """Send the START of a PAP login and do not wait for the reply; the session."""
    s = conn.session()
    s.send(tacacs.Packet.authen_start(user=user, data=password, authen_type=tacacs.AUTHEN_TYPE_PAP,
                                      version=tacacs.VERSION_ONE))
    return s


class Lifecycle(DaemonTestCase):
    CONFIG = None

    def start(self, module, script, mode="", body="", backend=BACKEND, options=None, **kw):
        path = self.scratch_file("backend.py", script)
        self.dir = os.path.dirname(path)
        if options is None:
            options = "childs min = 1\n\t\tchilds max = 1" if module == "external" else ""
        # Python needs its path in argv[0] to find its library
        return self.start_daemon(f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-I" "{path}" "{self.dir}" "{mode}"
		{options}
	}}
""" + backend + PERMIT + body, **kw)

    def wait_for_pipe(self):
        """Wait until a request is in the pipe to the SLOW_READER_MT child."""
        deadline = time.monotonic() + 10
        level = ""
        while level in ("", "0"):
            self.assertLess(time.monotonic(), deadline, "no request in the pipe to the child")
            time.sleep(0.02)
            try:
                with open(os.path.join(self.dir, "level")) as f:
                    level = f.read()
            except FileNotFoundError:
                pass

    def pids(self):
        """The pids of the back-ends, in the order of their start."""
        names = [n for n in os.listdir(self.dir) if n.startswith("pid.")]
        return [int(n[4:]) for n in sorted(names, key=lambda n: os.stat(os.path.join(self.dir, n)).st_mtime_ns)]

    def wait_for_pids(self, n, timeout=10):
        deadline = time.monotonic() + timeout
        while len(self.pids()) < n:
            self.assertLess(time.monotonic(), deadline, "no back-end %d started: %s" % (n, self.pids()))
            time.sleep(0.02)
        return self.pids()

    def journal(self, count=None, timeout=10):
        """[(pid, user)] of the requests that the back-ends got, when there are count of them."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                with open(os.path.join(self.dir, "journal")) as f:
                    entries = [(int(p), u) for p, u in (line.split() for line in f)]
            except FileNotFoundError:
                entries = []
            if count is None or len(entries) >= count:
                return entries
            self.assertLess(time.monotonic(), deadline, entries)
            time.sleep(0.02)

    def end_connection(self, d, c):
        """Close c and wait until the worker ends the connection and its sessions (needs CONNECTION_LOG)."""
        port = c.sock.getsockname()[1]
        c.close()
        d.wait_log("connection", "CONN-STOP %d\n" % port, timeout=10)

    def wait_for_file(self, name, timeout=10):
        deadline = time.monotonic() + timeout
        while not os.path.exists(os.path.join(self.dir, name)):
            self.assertLess(time.monotonic(), deadline, "no file %s" % name)
            time.sleep(0.02)

    def wait_for_message(self, log, pattern, timeout=10):
        deadline = time.monotonic() + timeout
        while not any(pattern.search(m) for m in list(log.messages)):
            self.assertLess(time.monotonic(), deadline, [m for m in log.messages if sys.executable.encode() in m])
            time.sleep(0.05)


class StderrAfterTheEndOfStdout(Lifecycle):
    """A child closes stdout and writes a stderr line after the module started the next child; the line goes to the
    log with the pid of the child that wrote it."""

    def check(self, module, mode):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start(module, STDERR_AFTER_STDOUT, mode)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        first = self.pids()[0]
        d.baseline.forget(first)
        self.wait_for_message(log, re.compile(rb": %s: %d: line after the end of stdout\Z" % (re.escape(sys.executable.encode()), first)))

    @needs_syslog
    def test_external(self):
        self.check("external", "plain")

    @needs_syslog
    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt")


@unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
class MtStdout(Lifecycle):
    """external-mt reads the answers of its child as they come."""

    @unittest.skipUnless(LINUX, "the test reads the CPU time of the worker from /proc")
    def test_end_of_stdout_with_select(self):
        """The child closes stdout and runs on: the worker starts a new child and does not read the end again and
        again. select(2) gives the end of a pipe as readable, not as a hang-up."""
        d = self.start("external-mt", CLOSES_STDOUT_MT, env={"IO_POLL_MECHANISM": "16"})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        # the next child can run already
        first = self.wait_for_pids(1)[0]
        d.baseline.forget(first)
        (worker,) = d.workers()
        self.wait_for_pids(2)
        before = cpu_ticks(worker)
        time.sleep(1)
        used = cpu_ticks(worker) - before
        self.assertLess(used, os.sysconf("SC_CLK_TCK") // 4, "the worker used %d ticks in 1 s" % used)
        with d.connect(timeout=5) as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")

    def test_answer_in_two_writes(self):
        """The body of an answer comes after its header: the worker waits for it and keeps the child."""
        d = self.start("external-mt", SPLIT_ANSWER_MT)
        for _ in range(2):
            with d.connect(timeout=10) as c:
                self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertEqual(len(self.pids()), 1, self.pids())


class IdleChildEnds(Lifecycle):
    """external: a child that ends while it has no request is replaced at once, as "childs min" asks."""

    def check(self, env=None):
        d = self.start("external", ACK_PLAIN, env=env)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        (first,) = self.wait_for_pids(1)
        d.baseline.forget(first)
        os.kill(first, signal.SIGKILL)
        self.wait_for_pids(2)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertEqual(len(self.pids()), 2, self.pids())

    def test_epoll(self):
        self.check()

    def test_select(self):
        self.check({"IO_POLL_MECHANISM": "16"})


class EndBeforeFirstRequest(Lifecycle):
    """A child that ends before its first request is replaced at once, also with select(2), which gives the end of
    stdout only to a reader."""

    def check(self, module, mode):
        d = self.start(module, ENDS_FIRST, mode, env={"IO_POLL_MECHANISM": "16"})
        first, _ = self.wait_for_pids(2)
        d.baseline.forget(first)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")

    def test_external(self):
        self.check("external", "plain")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt")


class IdleOutput(Lifecycle):
    """external: the module drops output of a child that has no request, and logs it once for each child; the child
    goes on."""

    @needs_syslog
    def test_external(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start("external", ANSWERS_AGAIN_PLAIN)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        # the extra answers come after the worker read the answer
        open(os.path.join(self.dir, "extra.1"), "w").close()
        (pid,) = self.pids()
        dropped = re.compile(rb": %s: %d: output without a request, dropped\Z" % (re.escape(sys.executable.encode()), pid))
        self.wait_for_message(log, dropped)
        # an extra answer to alice while the request of bob runs is out of sync
        self.wait_for_file("quiet.1")
        with d.connect() as c:
            self.assertEqual(c.pap("bob", "pw").status_name, "PASS")
        open(os.path.join(self.dir, "extra.2"), "w").close()
        self.wait_for_file("quiet.2")
        self.assertEqual(self.pids(), [pid])
        self.assertEqual(len([m for m in list(log.messages) if dropped.search(m)]), 1)


class AnswerThenEnd(Lifecycle):
    """external: a child that answers and then ends while it has no request is no early exit: the respawn throttle
    does not count it."""

    def test_external(self):
        d = self.start("external", ENDS_AFTER_ANSWER)
        # more ends than the throttle takes in 30 seconds
        for n in range(32):
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "pw").status_name, "PASS", n)
            # the child ended without a request: wait for the next one
            d.baseline.forget(self.wait_for_pids(n + 2)[n])


class CanceledRequest(Lifecycle):
    """The client ends the connection while the back-end works on its request: no back-end gets it again."""

    def test_external_child_ends(self):
        d = self.start("external", ENDS_WITHOUT_ANSWER_PLAIN, body=CONNECTION_LOG)
        c = d.connect()
        pap_start(c, "alice", "pw")
        ((first, _),) = self.journal(1)
        self.end_connection(d, c)
        d.baseline.forget(first)
        open(os.path.join(self.dir, "go"), "w").close()
        # the next request goes to the new child after a request that child_died() gave it
        with d.connect() as c:
            self.assertEqual(c.pap("bob", "pw").status_name, "PASS")
        self.assertEqual([u for _, u in self.journal()], ["alice", "bob"])

    @unittest.skipUnless(HAS_MT and LINUX, "external-mt; F_SETPIPE_SZ and FIONREAD of a pipe")
    def test_external_mt_unsent(self):
        """external-mt: the request of alice waits in the output queue of the worker when its session ends. The pipe to
        the child has one page, and the worker writes to it only when the page is free (poll(2) gives POLLOUT for a
        free page): the request of bob is in that page."""
        d = self.start("external-mt", SLOW_READER_MT, body=CONNECTION_LOG)
        held = d.connect(timeout=10)
        self.addCleanup(held.close)
        s = pap_start(held, "bob", "pw")
        self.wait_for_pipe()
        c = d.connect()
        pap_start(c, "alice", "pw")
        self.end_connection(d, c)
        open(os.path.join(self.dir, "go"), "w").close()
        self.assertEqual(tacacs.AuthenReply(s.recv()).status_name, "PASS")
        # the child reads the requests in order: the request of a later login comes after the canceled one
        with d.connect() as c:
            self.assertEqual(c.pap("last", "pw").status_name, "PASS")
        self.assertEqual([u for _, u in self.journal()], ["bob", "last"])

    @unittest.skipUnless(LINUX, "the TCP queues of the worker from /proc")
    def test_external_backlog(self):
        """The child of a canceled request ends while a request waits in the backlog: a new child takes it, also
        with "childs min = 0"."""
        d = self.start("external", ENDS_WITHOUT_ANSWER_PLAIN, body=CONNECTION_LOG,
                       options="childs min = 0\n\t\tchilds max = 1")
        c = d.connect()
        pap_start(c, "alice", "pw")
        ((first, _),) = self.journal(1)
        queued = d.connect(timeout=10)
        self.addCleanup(queued.close)
        s = pap_start(queued, "bob", "pw")
        # the request of bob is in the backlog
        wait_read(self, queued)
        self.end_connection(d, c)
        d.baseline.forget(first)
        open(os.path.join(self.dir, "go"), "w").close()
        self.assertEqual(tacacs.AuthenReply(s.recv()).status_name, "PASS")
        self.assertEqual([u for _, u in self.journal()], ["alice", "bob"])


# reads requests and answers none
NO_ANSWER = START + r"""
while True:
    plain_request()
"""


class TimedOutChild(Lifecycle):
    """external: the module replaces a child that did not answer in time at once, also with "childs min = 0"."""

    def test_external(self):
        d = self.start("external", NO_ANSWER, options="childs min = 0\n\t\tchilds max = 1\n\t\ttimeout = 1")
        with d.connect(timeout=10) as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "FAIL")
        # the next child can run already
        d.baseline.forget(self.pids()[0])
        self.wait_for_pids(2)


class UnsentTimeout(Lifecycle):
    """external-mt: a request that times out while it waits in the output queue goes to no child."""

    @unittest.skipUnless(HAS_MT and LINUX, "external-mt; F_SETPIPE_SZ and FIONREAD of a pipe")
    def test_external_mt(self):
        d = self.start("external-mt", SLOW_READER_MT, options="timeout = 2")
        held = d.connect(timeout=10)
        self.addCleanup(held.close)
        s = pap_start(held, "bob", "pw")
        self.wait_for_pipe()
        with d.connect(timeout=10) as c:
            self.assertNotEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertNotEqual(tacacs.AuthenReply(s.recv()).status_name, "PASS")
        open(os.path.join(self.dir, "go"), "w").close()
        with d.connect() as c:
            self.assertEqual(c.pap("last", "pw").status_name, "PASS")
        self.assertEqual([u for _, u in self.journal()], ["bob", "last"])


def crc(data):
    """crc32_update(0, data) of misc/crc32.c: CRC-32, polynomial 0x04c11db7, MSB first, no final XOR."""
    c = 0
    for b in data:
        c ^= b << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04c11db7 if c & 0x80000000 else c << 1) & 0xffffffff
    return c


@unittest.skipUnless(HAS_MT and LINUX, "external-mt; FIONREAD of a pipe")
class QueueAfterRestart(Lifecycle):
    """external-mt: the child ends after it got the request of carol, and the module gives the request to the next
    child. The request of a long login is ahead of it in the queue and fills the pipe to the next child. Then the
    session of carol ends."""

    LONG = "u" * 65000

    def check(self, request, expected, timeout=None):
        # child_died() queues the requests again in the order of the serial tree (CRC32 of the serial first)
        carol = b"serial-carol"
        long = next(s for s in (b"serial-long-%d" % i for i in range(1000)) if crc(s) < crc(carol))
        options = (f'script in {{ if ($$USER == carol) {{ set $$SERIAL = "{carol.decode()}" }} '
                   f'else {{ set $$SERIAL = "{long.decode()}" }} }}')
        if timeout:
            options += f"\n\t\ttimeout = {timeout}"
        d = self.start("external-mt", ENDS_AT_CAROL_MT, body=CONNECTION_LOG, options=options)
        held = d.connect(timeout=20)
        self.addCleanup(held.close)
        s = held.session()
        self.assertEqual(s.start(user="", authen_type=tacacs.AUTHEN_TYPE_ASCII).status_name, "GETUSER")
        self.assertEqual(s.cont(self.LONG).status_name, "GETPASS")
        start = time.monotonic()
        s.send(tacacs.Packet.authen_continue("p" * 65000))
        self.journal(1, timeout=20)
        c = d.connect()
        request(c)
        first = self.journal(2)[0][0]
        d.baseline.forget(first)
        # the pipe to the next child is full: the request of carol waits in the queue
        deadline = time.monotonic() + 10
        level, size = 0, 1
        while level < size:
            if timeout and time.monotonic() - start >= timeout:
                self.skipTest("the long login timed out before the pipe was full (a slow host)")
            self.assertLess(time.monotonic(), deadline, "the pipe to the next child is not full: %d" % level)
            time.sleep(0.02)
            try:
                with open(os.path.join(self.dir, "level")) as f:
                    level, size = map(int, f.read().split())
            except (FileNotFoundError, ValueError):
                pass
            if size > 120000:
                self.skipTest("the long login does not fill a pipe of %d bytes" % size)
        self.end_connection(d, c)
        if timeout:
            if time.monotonic() - start >= timeout:
                self.skipTest("the long login timed out before the session of carol ended (a slow host)")
            # the long login times out while the pipe is full
            time.sleep(timeout + 0.5)
        open(os.path.join(self.dir, "go"), "w").close()
        users = [u if len(u) < 100 else "long" for _, u in self.journal(len(expected), timeout=10)]
        self.assertEqual(users, expected)
        # no other request comes
        time.sleep(0.3)
        self.assertEqual(len(self.journal()), len(expected))

    def test_canceled_login(self):
        """The module removes the canceled login from the queue."""
        self.check(lambda c: pap_start(c, "carol", "pw"), ["long", "carol", "long"])

    def test_canceled_login_timeout(self):
        """The long login times out while the pipe is full, after the session of carol ended: the module frees each
        request once (AddressSanitizer)."""
        self.check(lambda c: pap_start(c, "carol", "pw"), ["long", "carol", "long"], timeout=5)


class RequestWithoutSerial(Lifecycle):
    """A "script in" can unset SERIAL. The module finds the answer of a child by it, so the request is an error."""

    def test_external(self):
        path = self.scratch_file("backend.py", HOLDS_ALICE_PLAIN)
        self.dir = os.path.dirname(path)
        d = self.start_daemon(f"""
	mavis module = external {{
		script in {{ if ($$USER == bob) {{ unset $$SERIAL }} }}
		exec = "{sys.executable}" "{sys.executable}" "-I" "{path}" "{self.dir}"
		childs min = 1
		childs max = 1
	}}
""" + BACKEND + PERMIT)
        with d.connect() as c:
            self.assertEqual(c.pap("bob", "pw").status_name, "ERROR")
        # the only child holds the request of alice, so the next request goes to the backlog
        with d.connect() as held:
            s = pap_start(held, "alice", "pw")
            self.wait_for_file("alice")
            with d.connect() as c:
                self.assertEqual(c.pap("bob", "pw").status_name, "ERROR")
            open(os.path.join(self.dir, "go"), "w").close()
            self.assertEqual(tacacs.AuthenReply(s.recv()).status_name, "PASS")


class ResultCode(Lifecycle):
    """The result code of an answer that the application does not handle makes the answer a backend error. Before,
    the request stayed without an answer."""

    def check(self, module, script):
        d = self.start(module, script)
        with d.connect() as c:
            self.assertEqual(c.pap("code-0", "pw").status_name, "PASS")
        for code in ("1", "2", "4", "5", "-1", "17", "99999999999"):
            if module == "external-mt" and code == "99999999999":
                continue    # the header has 32 bits
            with self.subTest(code=code), d.connect(timeout=5) as c:
                self.assertEqual(c.pap("code-" + code, "pw").status_name, "ERROR")
        # the same child answers all requests
        self.assertEqual(len(self.pids()), 1, self.pids())

    def test_external(self):
        self.check("external", CODE_PLAIN)

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", CODE_MT)


def wait_gone(test, pids, what, timeout=10):
    deadline = time.monotonic() + timeout
    while [p for p in pids if alive(p)]:
        test.assertLess(time.monotonic(), deadline, "%s %s still run" % (what, [p for p in pids if alive(p)]))
        time.sleep(0.02)


class ChildThatClosedStdout(Lifecycle):
    """A child closes stdout and runs on without a read of stdin. The module no longer uses it, but it ends the child
    when the worker ends."""

    def check(self, module, mode, options):
        d = self.start(module, CLOSES_STDOUT_RUNS_ON, mode, options=options, check=False)
        for user in ("alice", "bob"):
            with d.connect(timeout=10) as c:
                self.assertEqual(c.pap(user, "pw").status_name, "PASS")
        pids = self.wait_for_pids(2)
        self.wait_for_file("closed.%d" % pids[0])
        workers = d.workers()
        d.proc.terminate()
        self.assertEqual(d.proc.wait(STOP_TIMEOUT), 0)
        wait_gone(self, workers, "workers")
        wait_gone(self, pids, "back-ends")

    def test_external(self):
        # the second request needs a new child: the module took the first one out of its only slot
        self.check("external", "plain", "childs min = 0\n\t\tchilds max = 1")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt", "")


def io_child_list(pid):
    """The pids in the child list of misc/io_child.c in process pid, read from its memory (Linux)."""
    lib = os.path.realpath(os.path.join(prefix(), "lib", "libmavis.so"))
    out = subprocess.run(["readelf", "-sW", lib], stdout=subprocess.PIPE, check=True, text=True).stdout
    # the local symbols of a source file come after its FILE symbol
    after = out.split(" io_child.c\n", 1)
    match = re.search(r"^\s*\d+: ([0-9a-f]+)\s+\d+ OBJECT\s+LOCAL\s+\S+\s+\d+ list$", after[-1], re.M)
    if len(after) < 2 or not match:
        raise unittest.SkipTest("no symbol of the list in %s" % lib)
    with open("/proc/%d/maps" % pid) as f:
        base = min(int(line.split("-")[0], 16) for line in f if line.rstrip().endswith(lib))
    ptr = ctypes.sizeof(ctypes.c_void_p)
    fmt = "Q" if ptr == 8 else "I"
    pids = []
    with open("/proc/%d/mem" % pid, "rb") as mem:
        def word(addr, size=ptr, f=fmt):
            mem.seek(addr)
            return struct.unpack(f, mem.read(size))[0]
        entry = word(base + int(match.group(1), 16))
        # struct io_child_struct: pid, ended (int each), next
        nxt = (2 * 4 + ptr - 1) // ptr * ptr
        while entry:
            pids.append(word(entry, 4, "i"))
            entry = word(entry + nxt)
            if len(pids) > 1000:
                raise AssertionError("no end of the list")
    return pids


def ppid(pid):
    with open("/proc/%d/stat" % pid) as f:
        return int(f.read().rsplit(")", 1)[1].split()[1])


# Yama ptrace_scope 2 and 3 refuse the open of /proc/<pid>/mem
@unittest.skipUnless(LINUX and shutil.which("readelf") and ptrace_scope() < 2, "the test reads the memory of the "
                     "worker through /proc, and the address of the list with readelf")
class ChildList(Lifecycle):
    """An entry of the io_child list names a child that is not reaped: the entry of a child that ended goes at its
    reap, and the worker reaps each ended child."""

    def check(self, module, mode):
        d = self.start(module, ENDS_AFTER_STDIN, mode)
        for _ in range(4):
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        # the last child ends after its answer: wait until the worker started the next one, which runs
        pids = self.wait_for_pids(5)
        # the test checks the child that runs
        for pid in pids:
            d.baseline.forget(pid)
        (worker,) = d.workers()

        def unreaped(pid):
            try:
                return ppid(pid) == worker
            except (FileNotFoundError, ProcessLookupError):
                return False

        # the prune of a later retire or periodics() (each 2 s) reaps each ended child, the last one only periodics();
        # the running child stays. No SIGSTOP in this wait: a stop and a continue restart the poll timeout of the
        # worker.
        deadline = time.monotonic() + 10
        while len(list(filter(unreaped, pids))) > 1:
            self.assertLess(time.monotonic(), deadline, "the worker did not reap: %s" % list(filter(unreaped, pids)))
            time.sleep(0.05)
        last = list(filter(unreaped, pids))
        self.assertEqual(len(last), 1, "no child of %s runs" % pids)
        with open("/proc/%d/stat" % last[0]) as f:
            self.assertNotEqual(f.read().rsplit(")", 1)[1].split()[0], "Z", "the back-end %d ended" % last[0])
        # a sixth back-end: a back-end that runs ended, and the prune at its retire could stand in for periodics()
        self.assertEqual(len(self.pids()), 5, self.pids())
        # the entry goes in the same step as the reap: a stop can come between the two
        deadline = time.monotonic() + 2
        while True:
            sigstop(worker)
            try:
                listed = io_child_list(worker)
            finally:
                os.kill(worker, signal.SIGCONT)
            if listed == last or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual(listed, [p for p in listed if unreaped(p)], "an entry names no unreaped child of the worker")
        self.assertEqual(listed, last)

    def test_external(self):
        self.check("external", "plain")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.check("external-mt", "mt")


@unittest.skipUnless(LINUX, "ns_last_pid is a Linux file")
class NoSignalToAnEndedChild(Lifecycle):
    """When the worker ends, the module sends SIGTERM only to its children that run. The pid of a child that ended
    can belong to another process then.

    The test runs again in a pid namespace where it is root, and gives the pid of the ended child to a new process.
    """

    def outside(self):
        if os.environ.get(ROOT_PID_NAMESPACE):
            return False
        run_in_namespace(self, self.id(), {ROOT_PID_NAMESPACE: "1"}, None, unshare=UNSHARE_ROOT_PID)
        return True

    def reuse(self, pid):
        """A process with pid pid, which must be free."""
        with open("/proc/sys/kernel/ns_last_pid", "w") as f:
            f.write(str(pid - 1))
        p = subprocess.Popen(["sleep", "60"])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.pid, pid, "another process took the pid first")
        return p

    def stop(self, d, p):
        d.proc.terminate()
        self.assertEqual(d.proc.wait(STOP_TIMEOUT), 0)
        time.sleep(0.5)
        self.assertIsNone(p.poll(), "the process with the pid of the ended child got signal %s" % p.returncode)

    def test_external_idle_child(self):
        if self.outside():
            return
        d = self.start("external", ACK_PLAIN, check=False)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        (first,) = self.wait_for_pids(1)
        os.kill(first, signal.SIGKILL)
        deadline = time.monotonic() + 10
        while os.path.exists("/proc/%d" % first):
            self.assertLess(time.monotonic(), deadline, "the child did not end")
            time.sleep(0.02)
        # the next child, if the module starts one, must not take the pid after the reuse
        deadline = time.monotonic() + 2
        while len(self.pids()) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.stop(d, self.reuse(first))

    def test_external_child_that_closed_stdout(self):
        """The child closed stdout and ended later, while the module no longer used it."""
        if self.outside():
            return
        d = self.start("external", CLOSES_STDOUT_RUNS_ON, "plain", check=False)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        # "childs min = 1": the module starts the next child when it sees the end of stdout
        first, _ = self.wait_for_pids(2)
        os.kill(first, signal.SIGKILL)
        deadline = time.monotonic() + 10
        while os.path.exists("/proc/%d" % first):
            self.assertLess(time.monotonic(), deadline, "the child did not end")
            time.sleep(0.02)
        self.stop(d, self.reuse(first))

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_external_mt_throttled(self):
        """external-mt: the last child ended, and the throttle let no new child start."""
        if self.outside():
            return
        path = self.scratch_file("backend.sh", ENDS_AT_ONCE)
        work = os.path.dirname(path)
        d = self.start_daemon(f"""
	mavis module = external-mt {{
		exec = "/bin/sh" "sh" "{path}" "{work}"
	}}
""" + BACKEND + PERMIT, check=False)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "ERROR")
        with open(os.path.join(work, "ended")) as f:
            last = int(f.read().split()[-1])
        deadline = time.monotonic() + 10
        while os.path.exists("/proc/%d" % last):
            self.assertLess(time.monotonic(), deadline, "the child did not end")
            time.sleep(0.02)
        self.stop(d, self.reuse(last))


if __name__ == "__main__":
    unittest.main()
