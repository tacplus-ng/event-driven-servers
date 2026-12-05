# Copyright (C) 2026 TaranacLabs
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in
#    the documentation and/or other materials provided with the
#    distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESSED OR IMPLIED
# WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
# IN NO EVENT SHALL ITS AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.


"""spawnd and the workers: signals, connection life time."""

import collections
import os
import select
import signal
import subprocess
import threading
import time
import unittest

from tactest import LINUX, SOURCE, Closed, DaemonTestCase, Packet, ProtocolError, detect, needs_loopback_net
from tactest.daemon import DaemonError, alive, free_port, proc_stat
from tactest.tacacs import HEADER_LEN

POLICY = """
	user alice { password pap = clear alicepw }
	ruleset {
		rule { script { permit } }
	}
"""


class MayClose(DaemonTestCase):
    """#251: "single-connection may-close = yes" had no effect.

    The setting was parsed into the device, but the code that closes the
    connection looked at a copy in the connection context that was never
    set.
    """

    CONFIG = """
	single-connection may-close = yes
	device single {
		address = 127.0.0.3
		key = tactest
		single-connection = yes
	}
""" + POLICY

    def test_issue251_connection_closed_after_the_session(self):
        c = self.connect()
        self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        self.assertTrue(c.closed(timeout=3), "the daemon kept the connection open")

    @needs_loopback_net
    def test_issue251_single_connect_flag_keeps_the_connection(self):
        """A client that asks for single-connection, on a device that allows it, keeps the connection."""
        c = self.connect(source="127.0.0.3", single_connect=True)
        for _ in range(2):
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")


class NegatedAcl(DaemonTestCase):
    """spawnd "permit not <network>": the first entry that matches decides, also for two negated entries.

    parse_acl() did not step over "not" and took it as the address, so
    the configuration did not parse. It also put a negated entry into the
    network list of the entry before it, so an address had to be outside
    of both networks.
    """

    SPAWND = "\tpermit not 127.0.0.2/31\n\tpermit not 127.0.0.3/32\n"
    CONFIG = POLICY

    def test_address_outside_both_networks_is_permitted(self):
        self.assertEqual(self.connect().pap("alice", "alicepw").status_name, "PASS")

    def test_address_in_the_first_network_only_is_permitted(self):
        self.assertEqual(self.connect(source="127.0.0.2").pap("alice", "alicepw").status_name, "PASS")

    def test_address_in_both_networks_is_refused(self):
        self.assertTrue(self.connect(source="127.0.0.3").closed(timeout=3), "the daemon took the connection")


class KeepOpen(DaemonTestCase):
    """Without may-close the daemon answers further sessions on a connection, flag or not."""

    CONFIG = POLICY

    def test_two_sessions_without_the_flag(self):
        c = self.connect()
        for _ in range(2):
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")


@needs_loopback_net
class ConnectionTimeouts(DaemonTestCase):
    """connection timeout, fragment timeout and stateless timeout close the right connections.

    The worker checks the timeouts once a minute per connection. The
    check applied the connection timeout to UDP and not to TCP, the
    fragment timeout to every connection without a partial packet, and a
    header without its body did not count as a partial packet. Devices
    did not inherit fragment timeout and stateless timeout (-1, so
    expired at the first check). A TCP connection that never sent a byte
    had no idle time yet (last_io 0), so the first check closed it,
    whatever the connection timeout. All connections start together, the
    test waits past the first check and looks at each of them.
    """

    UDP = True
    PERIODIC = 60           # periodics_ctx() interval in main.c
    maxDiff = None
    CONFIG = """
	include = "%s"
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid} $${peer.address} $${peer.port}"
	}
	connection log = connection
	fragment timeout = 300
	stateless timeout = 300
	device inherit {
		address = 127.0.0.4
		key = tactest
		radius.key = radsecret
	}
	device conn-short {
		address = 127.0.0.2
		key = tactest
		radius.key = radsecret
		connection timeout = 5
		fragment timeout = 0
	}
	device frag-short {
		address = 127.0.0.3
		key = tactest
		radius.key = radsecret
		fragment timeout = 2
		stateless timeout = 5
	}
	user alice {
		password login = clear alicepw
		password pap = login
	}
	ruleset {
		rule { script { permit } }
	}
""" % os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg")

    def complete(self, source):
        c = self.connect(source=source)
        self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        return c

    def partial(self, source, length):
        c = self.connect(source=source)
        c.send_raw(c._wire(Packet.authen_start(user="alice"))[:length])
        return c

    def udp(self, source):
        r = self.radius("radsecret", source=source)
        r.access_request("alice", "alicepw", message_authenticator=True)
        return r

    def test_timeouts_close_the_right_connections(self):
        log_offset = self.daemon.log_size("connection")
        start = time.monotonic()
        tcp = {
            "idle, connection timeout 600": (self.complete("127.0.0.4"), False),
            "partial, inherited fragment timeout 300": (self.partial("127.0.0.4", HEADER_LEN + 4), False),
            "idle, connection timeout 5": (self.complete("127.0.0.2"), True),
            "header only, fragment timeout 2": (self.partial("127.0.0.3", HEADER_LEN), True),
            "partial body, fragment timeout 2": (self.partial("127.0.0.3", HEADER_LEN + 4), True),
            "idle, fragment timeout 2": (self.complete("127.0.0.3"), False),
            "silent, connection timeout 600": (self.connect(source="127.0.0.4"), False),
            "silent, connection timeout 5": (self.connect(source="127.0.0.2"), True),
        }
        udp = {
            "udp, inherited stateless timeout 300": (self.udp("127.0.0.4"), False),
            "udp, connection timeout 5": (self.udp("127.0.0.2"), False),
            "udp, stateless timeout 5": (self.udp("127.0.0.3"), True),
        }
        # the busy connection comes last, so its first check cannot fall within the setup
        busy = self.complete("127.0.0.2")
        tcp["busy, connection timeout 5"] = (busy, False)
        setup_done = time.monotonic()

        want = {name: closed for name, (_, closed) in list(tcp.items()) + list(udp.items())}

        def observe():
            got = {name: c.closed(timeout=0.05) for name, (c, _) in tcp.items()}
            log = self.daemon.read_log("connection", log_offset)
            for name, (r, _) in udp.items():
                got[name] = "CONN-STOP %s %d" % r.sock.getsockname()[:2] in log
            return got, log

        # wait for the expected closures and for the first check of the busy connection; the margin lets late checks run
        deadline, settled = setup_done + self.PERIODIC + 60, None
        while time.monotonic() < deadline and (settled is None or time.monotonic() < max(settled, setup_done + self.PERIODIC) + 5):
            self.assertEqual(busy.pap("alice", "alicepw").status_name, "PASS")
            got, log = observe()
            if settled is None and all(got[name] for name, closed in want.items() if closed):
                settled = time.monotonic()
            time.sleep(1)
        got, log = observe()
        self.assertEqual(got, want, "closed after %.0f s; connection log:\n%s" % (time.monotonic() - start, log))


def stop(test, pid):
    """SIGSTOP pid and wait until it is stopped."""
    os.kill(pid, signal.SIGSTOP)
    deadline = time.monotonic() + 5
    while proc_stat(pid)[0] != "T" and time.monotonic() < deadline:
        select.select([], [], [], 0.02)
    test.assertEqual(proc_stat(pid)[0], "T", "process %d did not stop" % pid)


@unittest.skipUnless(LINUX, "workers are found through /proc")
class StopAndContinue(DaemonTestCase):
    """#255: epoll_wait() interrupted (EINTR) made master and worker exit with status 70.

    Linux lets epoll_wait() fail with EINTR when the process was stopped and
    continued -- SIGSTOP/SIGCONT, a debugger attaching, the freezer of a
    container snapshot (the case in #255) -- even without a signal handler.
    io_sched.c took every error of the poll call for fatal. Both processes
    must sleep in epoll_wait() when stopped, so the test waits for idle.
    """

    CONFIG = POLICY
    STOPPED = 0.5

    def stop_and_continue(self, pid):
        stop(self, pid)
        select.select([], [], [], self.STOPPED)
        os.kill(pid, signal.SIGCONT)

    def test_issue255_worker_survives_stop_and_continue(self):
        self.assertEqual(self.connect().pap("alice", "alicepw").status_name, "PASS")
        (worker,) = self.daemon.workers()
        self.stop_and_continue(worker)
        self.assertEqual(self.connect().pap("alice", "alicepw").status_name, "PASS")
        self.assertEqual(list(self.daemon.workers()), [worker], "the worker was replaced")

    def test_issue255_master_survives_stop_and_continue(self):
        self.stop_and_continue(self.daemon.pid)
        # the master looks at its state once per second (periodics)
        select.select([], [], [], 1.5)
        self.assertIsNone(self.daemon.proc.poll(), "master exited:\n" + self.daemon.stderr_tail())
        self.assertEqual(self.connect().pap("alice", "alicepw").status_name, "PASS")


@unittest.skipUnless(LINUX, "workers are found through /proc")
class AbandonWorkers(DaemonTestCase):
    """#252: SIGUSR1 to the master made it exit with status 70 instead of abandoning its workers.

    tac_plus-ng.txt: "Sending SIGUSR1 to the master process will cause it
    to abandon existing child processes (these will continue to serve the
    existing connections only) and start new child processes."
    """

    CONFIG = None
    WATCH = 5.0

    def test_issue252_sigusr1_abandons_the_workers(self):
        d = self.start_daemon(POLICY)
        (old,) = d.workers()
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")

        os.kill(d.pid, signal.SIGUSR1)
        deadline = time.monotonic() + self.WATCH
        new = set()
        while time.monotonic() < deadline:
            self.assertIsNone(d.proc.poll(), "master exited after SIGUSR1:\n" + d.stderr_tail())
            with d.connect() as c:
                self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            new |= set(d.workers()) - {old}
            select.select([], [], [], 0.25)
        self.assertTrue(new, "no new worker within %.0f s" % self.WATCH)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS", "the abandoned worker stopped serving")
        held.close()
        # the abandoned worker leaves when its last connection is gone
        d.baseline = detect.Baseline(d, since=d.baseline)
        d.baseline.forget(old)


def listeners(pid):
    """{(protocol, port): socket inode} of the listening TCP and the UDP sockets of pid (Linux)."""
    table = {}
    for name, proto, state in (("tcp", "tcp", "0A"), ("tcp6", "tcp", "0A"), ("udp", "udp", "07"), ("udp6", "udp", "07")):
        try:
            with open("/proc/%d/net/%s" % (pid, name)) as f:
                next(f)
                for line in f:
                    fields = line.split()
                    if fields[3] == state:
                        table[fields[9]] = (proto, int(fields[1].rsplit(":", 1)[1], 16))
        except (OSError, StopIteration):
            pass
    out = {}
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except OSError:
            continue
        if target.startswith("socket:[") and target[8:-1] in table:
            out[table[target[8:-1]]] = target[8:-1]
    return out


@unittest.skipUnless(LINUX, "sockets and workers are found through /proc")
class ReloadKeepsListeners(DaemonTestCase):
    """SIGHUP re-executes spawnd; its listening sockets must survive that.

    The listeners were created with FD_CLOEXEC, so execve() closed them and
    the new image bound them again. In between the port was closed: new
    connections were refused, and those still in the listen backlog were
    reset. Every reload of the configuration did that to the clients.
    """

    CONFIG = None
    RELOADS = 3
    THREADS = 4

    def settle(self, d):
        """Wait until the workers retired by the reloads are gone, then take a new baseline.

        descendants(), not workers(): an exiting worker may no longer show
        its executable in /proc, but it isn't gone yet.
        """
        deadline = time.monotonic() + 10
        while len(d.descendants()) > 1 and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertEqual(list(d.descendants()), list(d.workers()), "retired workers did not exit")
        d.baseline = detect.Baseline(d, since=d.baseline)

    def test_sighup_keeps_the_listeners_under_load(self):
        d = self.start_daemon(POLICY, udp=True)
        before = listeners(d.pid)
        self.assertEqual(sorted(before), [("tcp", d.port), ("udp", d.udp_port)])

        failures = collections.Counter()
        done = [0]
        stop = threading.Event()

        def load():
            while not stop.is_set():
                try:
                    with d.connect(timeout=5.0) as c:
                        c.pap("alice", "alicepw")
                    done[0] += 1
                except (OSError, Closed, ProtocolError) as e:
                    failures[type(e).__name__] += 1

        threads = [threading.Thread(target=load) for _ in range(self.THREADS)]
        for t in threads:
            t.start()
        replaced = []
        try:
            for _ in range(self.RELOADS):
                d.reload()
                if listeners(d.pid) != before:
                    replaced.append(listeners(d.pid))
        finally:
            stop.set()
            for t in threads:
                t.join()
        self.assertGreater(done[0], 0)
        self.assertEqual(dict(failures), {}, "failed connections during %d reloads (%d succeeded)"
                         % (self.RELOADS, done[0]))
        self.assertEqual(replaced, [], "listening sockets replaced, before: %s" % before)
        self.settle(d)

    def test_sighup_honours_added_and_removed_listeners(self):
        d = self.start_daemon(POLICY, listen={"old": ""})
        before = listeners(d.pid)
        with d.connect(listener="old") as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

        del d.listen["old"]
        d.listen["new"] = ""
        d.ports["new"] = free_port(d.address)
        d.reload()

        after = listeners(d.pid)
        self.assertEqual(sorted(after), sorted([("tcp", d.port), ("tcp", d.ports["new"])]))
        self.assertEqual(after[("tcp", d.port)], before[("tcp", d.port)], "the kept listener was replaced")
        with d.connect(listener="new") as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with self.assertRaises(ConnectionRefusedError):
            d.connect(timeout=2.0, listener="old").close()
        self.settle(d)


@unittest.skipUnless(LINUX, "the workers are found through /proc")
class WorkerEndsAtTheUserLimit(DaemonTestCase):
    """A worker that ends while spawnd has turned off its listeners at the user limit.

    spawnd_accepted() stops reading the listeners when the last user slot
    is taken ("overload = queue", the default). Only an SCM_DONE message of
    a worker turned them on again. A worker that ended (a crash, an exit)
    gave back its slots, but the listeners stayed off, so spawnd took no
    new connection.
    """

    CONFIG = None
    SPAWND = "\tspawn { instances min = 1 instances max = 1 users min = 1 users max = 1 }\n"

    def test_new_connection_after_the_worker_ended(self):
        d = self.start_daemon(POLICY, spawnd=self.SPAWND, check=False)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        for pid in d.workers():
            os.kill(pid, signal.SIGKILL)
        held.close()
        deadline = time.monotonic() + 10
        while True:
            try:
                with d.connect(timeout=2.0) as c:
                    if c.pap("alice", "alicepw").status_name == "PASS":
                        break
            except (OSError, Closed, ProtocolError):
                pass
            self.assertLess(time.monotonic(), deadline, "no new connection after the worker ended\n" + d.stderr_tail())
            select.select([], [], [], 0.1)

    def test_new_connection_after_sigusr1(self):
        """SIGUSR1 abandons the workers, so spawnd counts no users: it must take a new connection for a new worker."""
        d = self.start_daemon(POLICY, spawnd=self.SPAWND, check=False)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        os.kill(d.pid, signal.SIGUSR1)
        deadline = time.monotonic() + 15
        while True:     # spawnd sees the signal in periodics(), within 8 s
            try:
                with d.connect(timeout=2.0) as c:
                    if c.pap("alice", "alicepw").status_name == "PASS":
                        break
            except (OSError, Closed, ProtocolError):
                pass
            self.assertLess(time.monotonic(), deadline, "no new connection after SIGUSR1\n" + d.stderr_tail())
            select.select([], [], [], 0.1)
        held.close()

    def test_retiring_worker_keeps_the_limit(self):
        """A worker at its "retire limit" sends SCM_DYING and still serves its connection: spawnd must not take another one."""
        d = self.start_daemon("\tretire limit = 1\n" + POLICY, spawnd=self.SPAWND, check=False)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        select.select([], [], [], 1.5)  # spawnd reads SCM_DYING
        with self.assertRaises((OSError, Closed, ProtocolError)):
            with d.connect(timeout=3.0) as c:
                c.pap("alice", "alicepw")
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")


@unittest.skipUnless(LINUX, "workers are found through /proc")
class DyingWorker(DaemonTestCase):
    """A new connection when the only worker with room left was told it may die.

    spawnd_main() sends SCM_MAY_DIE to idle workers above "instances min"
    and flags them dying. Such a worker closes its spawnd socket and exits
    without reading what is still queued there. #328 made
    spawnd_accepted() skip these workers, but when "instances max" was
    reached and every other worker was full, it still handed the
    connection to one of them, and the client lost the connection.

    The test stops the idle worker before the periodic tells it that it
    may die, so spawnd still has it, flagged dying, when the connection
    comes. Then the worker continues and reads SCM_MAY_DIE first.
    """

    CONFIG = None
    SPAWND = "\tspawn { instances min = 1 instances max = 2 users min = 1 users max = 1 }\n"

    @staticmethod
    def after_next_tick(margin=2):
        """Wait until margin seconds after the next time spawnd flags idle workers dying.

        periodics() in mavis/spawnd_main.c runs once a second and flags them only in a
        second that is a multiple of 8, so the flag comes up to 1 s after that boundary.
        """
        now = time.time()
        select.select([], [], [], (int(now) // 8 + 1) * 8 + margin - now)

    @staticmethod
    def resume(pid):
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass        # the worker exited, as the test expects

    def test_connection_while_the_free_worker_may_die(self):
        d = self.start_daemon(POLICY, spawnd=self.SPAWND)
        (first,) = d.workers()
        full = self.connect(daemon=d)
        self.assertEqual(full.pap("alice", "alicepw").status_name, "PASS")
        # the second worker must stop before spawnd can flag it: start right after a flag run
        self.after_next_tick()
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        (idle,) = set(d.workers()) - {first}
        # let spawnd count the closed connection before the worker stops
        select.select([], [], [], 0.5)
        stop(self, idle)
        self.addCleanup(self.resume, idle)

        self.after_next_tick()

        c = self.connect(daemon=d, timeout=5.0)
        select.select([], [], [], 0.5)
        self.resume(idle)
        try:
            reply = c.pap("alice", "alicepw")
        except (Closed, ConnectionResetError):
            self.fail("spawnd passed the connection to the worker that was told it may die")
        self.assertEqual(reply.status_name, "PASS")

        deadline = time.monotonic() + 5
        while alive(idle) and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertFalse(alive(idle), "the idle worker was not told it may die")
        # with the connections closed, spawnd may retire any worker above "instances min"
        d.baseline = detect.Baseline(d, since=d.baseline)
        for pid in d.workers():
            d.baseline.forget(pid)


@unittest.skipUnless(LINUX, "the workers are found through /proc")
class WorkerConfigurationError(DaemonTestCase):
    """A worker that exits with EX_CONFIG (78) does not stop spawnd.

    Each worker reads the configuration when it starts. An "address file"
    that changed after the start and does not parse makes the new worker
    exit with 78. spawnd then exited with 78 too, so the service stopped,
    also after the file was fixed.
    """

    CONFIG = None

    def login_within(self, d, seconds, message):
        deadline = time.monotonic() + seconds
        while True:     # a connection makes spawnd start a new worker
            self.assertIsNone(d.proc.poll(), "the master exited:\n" + d.stderr_tail())
            try:
                with d.connect(timeout=2.0) as c:
                    if c.pap("alice", "alicepw").status_name == "PASS":
                        return
            except (OSError, Closed, ProtocolError):
                pass
            self.assertLess(time.monotonic(), deadline, message + "\n" + d.stderr_tail())
            select.select([], [], [], 0.1)

    def write(self, path, text):
        with open(path + ".new", "w") as f:
            f.write(text)
        os.replace(path + ".new", path)

    def break_and_fix(self, d, path, bad, good):
        """Write bad to path, end the workers, see the new workers fail, then write good: a new worker serves."""
        self.login_within(d, 10, "no login before the change")
        self.write(path, bad)
        for pid in d.workers():
            os.kill(pid, signal.SIGKILL)
        failed = 0
        deadline = time.monotonic() + 10
        while failed < 2:       # the new workers read the file that does not parse
            self.assertIsNone(d.proc.poll(), "the master exited:\n" + d.stderr_tail())
            self.assertLess(time.monotonic(), deadline, "no failed login\n" + d.stderr_tail())
            try:
                with d.connect(timeout=2.0) as c:
                    c.pap("alice", "alicepw")
            except (OSError, Closed, ProtocolError):
                failed += 1
            select.select([], [], [], 0.5)
        select.select([], [], [], 1.5)  # periodics() of spawnd sees the exit of the last worker
        self.assertIsNone(d.proc.poll(), "the master exited:\n" + d.stderr_tail())
        self.write(path, good)
        self.login_within(d, 10, "no login after the file was fixed")

    def test_worker_with_a_configuration_error_does_not_stop_the_service(self):
        """parse_file() exits with EX_CONFIG and sends nothing to spawnd."""
        addresses = self.scratch_file("addresses", "127.0.0.3\n")
        d = self.start_daemon(POLICY + '\tdevice filenas {\n\t\taddress file = "%s"\n\t\tkey = filekey\n\t}\n' % addresses,
                              check=False)
        self.break_and_fix(d, addresses, "no-address\n", "127.0.0.3\n")

    def test_configuration_error_at_the_start_stops_the_daemon(self):
        """Before a worker has read the configuration, a configuration error still stops spawnd."""
        addresses = self.scratch_file("bad-addresses", "no-address\n")
        for name, body in (("syntax", POLICY + "\tno such directive\n"),
                           ("address file", POLICY + '\tdevice filenas {\n\t\taddress file = "%s"\n\t}\n' % addresses)):
            with self.subTest(error=name):
                try:
                    d = self.start_daemon(body, check=False)
                except DaemonError as e:
                    self.assertIn("exited with code 78", str(e))
                    continue
                try:    # start_daemon() can see the worker before it reads the configuration
                    self.assertEqual(d.proc.wait(timeout=10), 78, d.stderr_tail())
                except subprocess.TimeoutExpired:
                    self.fail("the master did not exit\n" + d.stderr_tail())

    def test_worker_with_a_syntax_error_does_not_stop_the_service(self):
        """cfg_read_config() sends SCM_BAD_CFG to spawnd before it exits with EX_CONFIG."""
        d = self.start_daemon(POLICY, check=False)
        good = d.config_text()
        self.break_and_fix(d, d.cfg, good.replace("ruleset {", "no such directive\n\truleset {", 1), good)
