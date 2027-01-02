"""external-mt: the life of a request in the module, from mavis_send_in() to its end.

A request waits in the output queue of the worker (QUEUED) until a child gets its first byte (SENT), and then until
its result is fixed (READY) and the application takes it. A cancel ends it in each of these phases, and a timeout of
a request that no child got takes it out of the queue. The back-end is tactest/mavis_life_backend.py: it can stop
reading its stdin, so that the requests stay in the queue of the worker.
"""

import glob
import json
import os
import re
import signal
import socket
import struct
import sys
import time
import unittest
from unittest import mock

from tactest import LINUX, needs_epoll, sanitizers, tacacs
from tactest import mavis_life_backend as backend
from tactest.daemon import alive, proc_stat, sigstop
from test_mavis import BACKEND, CONNECTION_LOG, PERMIT
from test_mavis_backend_fds import HAS_MT
from test_mavis_backend_lifecycle import Lifecycle, crc, pap_start
from test_mavis_wire import wait_read

CHPASS = BACKEND.replace("login backend = mavis", "login backend = mavis chpass")
# each request is larger than the one-page pipe of a "small" child
LARGE = '\tmavis format custom_0 = "%s"\n' % ("x" * 5000)


def daemon_end(c):
    """A function that gives the state and the unread bytes of the daemon end of connection c, also after c is closed
    (Linux, IPv4; /proc/net/tcp prints the address in host order)."""
    def end(addr):
        return "%08X:%04X" % (struct.unpack("=I", socket.inet_aton(addr[0]))[0], addr[1])

    mine, peer = end(c.sock.getsockname()), end(c.sock.getpeername())

    def state():
        with open("/proc/net/tcp") as f:
            for fields in (line.split() for line in f.readlines()[1:]):
                if (fields[1], fields[2]) == (peer, mine):
                    return int(fields[3], 16), int(fields[4].split(":")[1], 16)
        return None, 0
    return state


@unittest.skipUnless(HAS_MT and LINUX, "external-mt; F_SETPIPE_SZ and FIONREAD of a pipe")
class Queue(Lifecycle):

    def start(self, options="", small=True, stall=True, backend_config=BACKEND, body="", **kw):
        """Start the daemon; with stall, the first child reads no request until unstall()."""
        self.dir = os.path.dirname(self.scratch_file("backend", "the files of tactest/mavis_life_backend.py\n"))
        if stall:
            open(os.path.join(self.dir, "stall"), "w").close()
        d = self.start_daemon(f"""
	mavis module = external-mt {{
		{options}
		exec = "{sys.executable}" "{sys.executable}" "-I" "{backend.__file__}" "{self.dir}" "{"small" if small else ""}"
	}}
""" + backend_config + PERMIT + CONNECTION_LOG + body, **kw)
        return d

    def connect(self, d, timeout=10):
        """A connection; the first one waits until the first child can take requests."""
        c = d.connect(timeout=timeout)
        self.addCleanup(c.close)
        (first, *_) = self.wait_for_pids(1)
        self.wait_for_file("ready.%d" % first)
        return c

    def journal(self, count=None, timeout=10):
        """The requests that the children got, as dicts (see tactest/mavis_life_backend.py)."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                with open(os.path.join(self.dir, "journal")) as f:
                    entries = [json.loads(line) for line in f]
            except FileNotFoundError:
                entries = []
            if count is None or len(entries) >= count:
                return entries
            self.assertLess(time.monotonic(), deadline, entries)
            time.sleep(0.02)

    def users(self):
        return [e["user"] for e in self.journal()]

    def level(self):
        """(bytes in the stdin pipe of the stalled child, pipe size)."""
        try:
            with open(os.path.join(self.dir, "level")) as f:
                return tuple(map(int, f.read().split()))
        except FileNotFoundError:
            return 0, 0

    def wait_for_pipe(self):
        """Wait until a request is in the stdin pipe of the stalled child."""
        deadline = time.monotonic() + 10
        while not self.level()[0]:
            self.assertLess(time.monotonic(), deadline, "no request in the pipe to the child")
            time.sleep(0.02)

    def unstall(self):
        os.unlink(os.path.join(self.dir, "stall"))

    def hold(self, user):
        open(os.path.join(self.dir, "hold." + user), "w").close()

    def release(self, user):
        """The child answers the held request of user; wait until the answer is in its stdout pipe."""
        os.unlink(os.path.join(self.dir, "hold." + user))
        self.wait_for_file("answered." + user)

    def queued(self, d, user):
        """A PAP login of user whose request waits in the output queue of the worker: (connection, session)."""
        c = self.connect(d)
        s = pap_start(c, user, "pw")
        wait_read(self, c)
        return c, s

    def status(self, s):
        return tacacs.AuthenReply(s.recv()).status_name

    def stderr(self, d):
        with open(d.stderr_path, errors="replace") as f:
            return f.read()

    def wait_daemon_end(self, state, ready):
        """Wait until ready(state, unread) is true for state(), a daemon_end()."""
        deadline = time.monotonic() + 10
        while not ready(*state()):
            self.assertLess(time.monotonic(), deadline, state())
            time.sleep(0.01)

    def stop_idle(self, worker):
        """SIGSTOP the worker while it waits in epoll_wait(): its ready list is empty, so the events that come while
        it is stopped come in one batch, in the order in which they came."""
        deadline = time.monotonic() + 10
        while (proc_stat(worker) or ("gone",))[0] != "S":
            self.assertLess(time.monotonic(), deadline, proc_stat(worker))
            time.sleep(0.005)
        sigstop(worker)

    def chpw(self, c, user):
        """Send a password change of user; do not wait for the reply."""
        s = c.session()
        # action 2: change the password (RFC 8907 5.1)
        self.assertEqual(s.start(user=user, action=2).status_name, "GETDATA")
        self.assertEqual(s.cont("old").status_name, "GETPASS")
        self.assertEqual(s.cont("new").status_name, "GETPASS")
        s.send(tacacs.Packet.authen_continue("new"))
        return s

    def test_duplicate_serial(self):
        """A "script in" gives a live request a serial that the request of bob has: the module refuses it at once.
        Before, the cancel or the timeout of one request could take the other one."""
        d = self.start('script in { if ($$USER == plug) { set $$SERIAL = "s-plug" } else { set $$SERIAL = "s-dup" } }')
        plug = pap_start(self.connect(d), "plug", "pw")
        self.wait_for_pipe()
        _, bob = self.queued(d, "bob")
        # without the refusal, alice waits for the module timeout (60 s)
        with d.connect(timeout=5) as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "ERROR")
        self.unstall()
        self.assertEqual((self.status(plug), self.status(bob)), ("PASS", "PASS"))
        # the serial is free again after the answer of bob
        with d.connect() as c:
            self.assertEqual(c.pap("dave", "pw").status_name, "PASS")
        self.assertEqual(self.users(), ["plug", "bob", "dave"])

    @needs_epoll
    def test_serial_of_a_ready_request(self):
        """The answer of bob and the request of carol, with the same serial, come in one poll batch, the answer first:
        bob waits for its delivery (READY) while carol is queued. The end of bob keeps the request of carol."""
        # epoll gives the events of one batch in the order in which they came; poll() gives the socket first
        with mock.patch.dict(os.environ, IO_POLL_MECHANISM="4"):
            d = self.start('script in { set $$SERIAL = "s-r" }', small=False, stall=False)
        self.hold("bob")
        pap_start(self.connect(d), "bob", "pw")
        self.journal(1)
        c = self.connect(d)
        carol = c.session()
        self.assertEqual(carol.start(user="carol").status_name, "GETPASS")
        (worker,) = d.workers()
        self.stop_idle(worker)
        try:
            self.release("bob")
            carol.send(tacacs.Packet.authen_continue("pw"))
            self.wait_daemon_end(daemon_end(c), lambda state, unread: unread > 0)
        finally:
            os.kill(worker, signal.SIGCONT)
        self.assertEqual(self.status(carol), "PASS")
        self.assertEqual(self.users(), ["bob", "carol"])

    def test_cancel_queued(self):
        """The session of bob ends while its request waits in the output queue: no child gets it."""
        d = self.start()
        plug = pap_start(self.connect(d), "plug", "pw")
        self.wait_for_pipe()
        bob, _ = self.queued(d, "bob")
        self.end_connection(d, bob)
        _, carol = self.queued(d, "carol")
        self.unstall()
        self.assertEqual((self.status(plug), self.status(carol)), ("PASS", "PASS"))
        self.assertEqual(self.users(), ["plug", "carol"])
        self.assertEqual(len(self.pids()), 1, self.pids())

    @unittest.skipUnless(os.sysconf("SC_PAGE_SIZE") == backend.PAGE, "the one-page pipe must be smaller than LARGE")
    def test_cancel_partly_written(self):
        """The session of bob ends while a part of its request is in the pipe: the rest follows, and the request of
        carol after it."""
        d = self.start(body=LARGE)
        bob = self.connect(d)
        pap_start(bob, "bob", "pw")
        self.wait_for_pipe()
        part = self.level()[0]
        _, carol = self.queued(d, "carol")
        self.end_connection(d, bob)
        self.unstall()
        self.assertEqual(self.status(carol), "PASS")
        entries = self.journal()
        self.assertEqual([e["user"] for e in entries], ["bob", "carol"])
        self.assertLess(part, entries[0]["len"], "the pipe took the whole request of bob")
        self.assertEqual(len(self.pids()), 1, self.pids())

    def test_cancel_sent(self):
        """The session of bob ends while the child has its request: the module forgets the request at once, and the
        late answer has no request."""
        d = self.start(stall=False)
        self.hold("bob")
        bob = self.connect(d)
        pap_start(bob, "bob", "pw")
        self.journal(1)
        self.end_connection(d, bob)
        self.release("bob")
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertEqual(self.stderr(d).count("Request not found\n"), 1)

    @needs_epoll
    def test_cancel_ready(self):
        """The answer of bob and the end of its session come in one poll batch, the answer first: the cancel ends the
        request while it waits for its delivery (READY), and nothing delivers it later."""
        # epoll gives the events of one batch in the order in which they came; poll() gives the socket first
        with mock.patch.dict(os.environ, IO_POLL_MECHANISM="4"):
            d = self.start(stall=False)
        self.hold("bob")
        bob = self.connect(d)
        pap_start(bob, "bob", "pw")
        self.journal(1)
        port, end = bob.sock.getsockname()[1], daemon_end(bob)
        (worker,) = d.workers()
        self.stop_idle(worker)
        try:
            self.release("bob")
            bob.close()
            # CLOSE_WAIT: the daemon end has the end of the connection
            self.wait_daemon_end(end, lambda state, unread: state == 8)
        finally:
            os.kill(worker, signal.SIGCONT)
        d.wait_log("connection", "CONN-STOP %d\n" % port, timeout=10)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "pw").status_name, "PASS")
        self.assertNotIn("Request not found", self.stderr(d))
        self.assertEqual(len(self.pids()), 1, self.pids())

    def test_timeout_queued(self):
        """The request of bob times out while it waits in the output queue: no child gets it."""
        d = self.start("timeout = 2")
        plug = pap_start(self.connect(d), "plug", "pw")
        self.wait_for_pipe()
        with d.connect(timeout=10) as c:
            self.assertEqual(c.pap("bob", "pw").status_name, "FAIL")
        self.assertEqual(self.status(plug), "FAIL")
        self.unstall()
        with d.connect() as c:
            self.assertEqual(c.pap("carol", "pw").status_name, "PASS")
        self.assertEqual(self.users(), ["plug", "carol"])

    def test_cancel_positions(self):
        """Sessions end while their requests are at the head, in the middle and at the end of the output queue: the
        others go to the child in their order, and so does a request that comes after the end of the queue changed."""
        d = self.start()
        plug = pap_start(self.connect(d), "plug", "pw")
        self.wait_for_pipe()
        waiting = {user: self.queued(d, user) for user in ("a", "b", "c", "d", "e")}
        for user in ("a", "c", "e"):
            self.end_connection(d, waiting[user][0])
        _, f = self.queued(d, "f")
        self.unstall()
        self.assertEqual([self.status(s) for s in (plug, waiting["b"][1], waiting["d"][1], f)], ["PASS"] * 4)
        self.assertEqual(self.users(), ["plug", "b", "d", "f"])
        self.assertEqual(len(self.pids()), 1, self.pids())

    def test_cancel_only_queued(self):
        """The session of the only request in the output queue ends: the module stops writing to the child, and the
        child stays."""
        d = self.start()
        plug = pap_start(self.connect(d), "plug", "pw")
        self.wait_for_pipe()
        a, _ = self.queued(d, "a")
        self.end_connection(d, a)
        self.unstall()
        self.assertEqual(self.status(plug), "PASS")
        with d.connect() as c:
            self.assertEqual(c.pap("f", "pw").status_name, "PASS")
        self.assertEqual(self.users(), ["plug", "f"])
        self.assertEqual(len(self.pids()), 1, self.pids())

    def test_cancel_after_restart(self):
        """The child ends with 20 requests, and the module gives them to the next child; the pipe to it takes only a
        part of them. Then all sessions end: the requests that are not in the pipe go to no child."""
        timeout = 8
        d = self.start(f"timeout = {timeout}", small=False, stall=False, body=LARGE)
        start = time.monotonic()
        conns = []
        for n in range(20):
            c = self.connect(d)
            pap_start(c, "hang%02d" % n, "pw")
            conns.append(c)
        first = self.journal(20)
        # each request is in the journal: the module armed each timer before this time
        armed = time.monotonic()
        open(os.path.join(self.dir, "stall"), "w").close()
        (pid,) = self.pids()
        d.baseline.forget(pid)
        os.kill(pid, signal.SIGKILL)
        self.wait_for_pids(2)
        # the module writes to the pipe of the next child until the pipe has no free page; the kernel does not fill
        # each page, so the level can stop below the pipe size
        deadline = time.monotonic() + 10
        level, size = self.level()
        stable = 0
        while stable < 10 or not level:
            self.assertLess(time.monotonic(), deadline, "the pipe to the next child does not fill: %d" % level)
            time.sleep(0.02)
            last, (level, size) = level, self.level()
            stable = stable + 1 if level == last else 0
        if sum(e["len"] for e in first) <= size:
            self.skipTest("20 requests do not fill a pipe of %d bytes" % size)
        for c in conns:
            self.end_connection(d, c)
        if time.monotonic() - start >= timeout:
            self.skipTest("the sessions ended after the module timeout (a slow host)")
        # the timers of the canceled requests come due: none may be left on a freed request
        time.sleep(max(0, armed + timeout + 0.5 - time.monotonic()))
        # the child read nothing yet: the pipe has each byte that the module wrote to it
        written = self.level()[0]
        self.unstall()
        with d.connect() as c:
            self.assertEqual(c.pap("carol", "pw").status_name, "PASS")
        # the next child gets the requests in the order of the serial tree (the CRC32 of the serial first); a request
        # with a byte in the pipe arrives whole
        order = sorted(first, key=lambda e: (crc(e["serial"].encode()), e["serial"].encode()))
        offset, sent = 0, []
        for e in order:
            if offset >= written:
                break
            offset += e["len"]
            sent.append(e["user"])
        self.assertLess(len(sent), 20)
        second = [e for e in self.journal() if e["pid"] != pid]
        self.assertEqual([e["user"] for e in second], sent + ["carol"])
        lengths = {e["user"]: e["len"] for e in first}
        self.assertEqual([e["len"] for e in second[:-1]], [lengths[u] for u in sent])

    @unittest.skipUnless("address" in sanitizers("tac_plus-ng"), "LeakSanitizer needs an AddressSanitizer build")
    def test_drop_frees_requests(self):
        """The worker exits while the child has a password change of a session that ended: the module frees the
        request. The leak report of LeakSanitizer has every heap block that is live at the exit; the module is
        unloaded before the report, so its frames have no name."""
        env = {"ASAN_OPTIONS": "detect_leaks=1:fast_unwind_on_malloc=0",
               "LSAN_OPTIONS": "use_globals=0:use_stacks=0:use_registers=0:use_tls=0"}
        with mock.patch.dict(os.environ, env):
            # a debug mask (DNS: no output here) makes the worker write "Exiting." to stderr_path
            d = self.start(small=False, stall=False, backend_config=CHPASS, check=False, debug=1 << 20)
        self.hold("alice")
        c = self.connect(d)
        self.chpw(c, "alice")
        self.assertEqual(self.journal(1)[0]["tactype"], "CHPW")
        self.end_connection(d, c)
        ((pid, start),) = d.workers().items()
        d.proc.terminate()
        deadline = time.monotonic() + 30
        while alive(pid, start) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(pid, start), "worker %d did not exit" % pid)
        self.assertRegex(self.stderr(d), r"(?m)^%d: .* Exiting\.$" % pid)
        report = ""
        for path in glob.glob(os.path.join(d.tmp, "*san.%d" % pid)):
            with open(path) as f:
                report += f.read()
        for text in ("ERROR: LeakSanitizer", " in main ", "SUMMARY: AddressSanitizer"):
            self.assertIn(text, report)
        blocks = re.split(r"\n(?=(?:Direct|Indirect) leak)", report)
        # a block that names the module: the module was not unloaded, and the test would not see its blocks;
        # av_new: the av_ctx of the request, which the application made
        marks = ("<unknown module>", "libmavis_external-mt", " in av_new ")
        # rbnode_alloc: the node pool of misc/rbtree.c, which is never freed
        self.assertEqual([b for b in blocks if any(m in b for m in marks) and " in rbnode_alloc " not in b], [])


if __name__ == "__main__":
    unittest.main()
