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
import contextlib
import ctypes
import errno
import os
import platform
import re
import resource
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

from tactest import (LINUX, SOURCE, SYSLOG, UNSHARE, Closed, Connection, Daemon, DaemonTestCase, Packet, ProtocolError,
                     Syslog, config, detect, features, needs_loopback_net, needs_epoll, needs_syslog, needs_unix_diag,
                     needs_wchan, radius, run_in_namespace, skip_without_namespace, stop_in_epoll_wait, syslog_outside,
                     syslog_socket, wchan)
from tactest.daemon import (EX_TEMPFAIL, STOP_TIMEOUT, TCP_LISTEN, DaemonError, alive, binary, connections, cpu_seconds,
                            free_port, free_udp_port, parse_only, prefix, proc_stat, process_title, sanitizer_env,
                            sanitizers, signal_masks, sigstop, spawnd_queue, spawnd_socket, tcp_fds, tcp_table,
                            unix_socket)
from tactest.daemon import _sock_diag_dump, sock_diag_missing
from tactest.daemon import event_loop_waits as daemon_event_loop_waits
from tactest.daemon import socket_inodes as daemon_socket_inodes
from tactest.tacacs import HEADER_LEN, proxy_v2
from test_radius import NAS
from test_radius import POLICY as RADIUS_POLICY
from test_radius import SECRET as RADIUS_SECRET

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

    @needs_loopback_net
    def test_address_in_the_first_network_only_is_permitted(self):
        self.assertEqual(self.connect(source="127.0.0.2").pap("alice", "alicepw").status_name, "PASS")

    @needs_loopback_net
    def test_address_in_both_networks_is_refused(self):
        self.assertTrue(self.connect(source="127.0.0.3").closed(timeout=3), "the daemon took the connection")


@needs_loopback_net
class MayCloseIdle(DaemonTestCase):
    """The idle check closes a single-connection context only with "may-close = yes".

    periodics_ctx() tested the tristate for truth, so "may-close = no"
    (TRISTATE_NO, 2) closed the idle connection, as "yes" does.
    """

    PERIODIC = 60           # periodics_ctx() interval in main.c
    CONFIG = """
	device no {
		address = 127.0.0.2
		key = tactest
		single-connection = yes
		single-connection may-close = no
	}
	device yes {
		address = 127.0.0.3
		key = tactest
		single-connection = yes
		single-connection may-close = yes
	}
	device unset {
		address = 127.0.0.4
		key = tactest
		single-connection = yes
	}
""" + POLICY

    def test_idle_check_closes_only_with_may_close_yes(self):
        conns = {}
        # "yes" opens last: its check comes after the other two, and its early-close window starts before it opens
        for name, source in (("no", "127.0.0.2"), ("unset", "127.0.0.4"), ("yes", "127.0.0.3")):
            yes_opened = time.monotonic()
            conns[name] = self.connect(source=source, single_connect=True)
            self.assertEqual(conns[name].pap("alice", "alicepw").status_name, "PASS")
        setup_done = time.monotonic()
        early = conns["yes"].closed(timeout=max(0.05, yes_opened + self.PERIODIC - 5 - time.monotonic()))
        self.assertFalse(early, "may-close = yes closed the single connection before the periodic check")
        self.assertTrue(conns["yes"].closed(timeout=35), "may-close = yes kept the idle connection open")
        # the margin lets late checks run
        select.select([], [], [], max(0, setup_done + self.PERIODIC + 5 - time.monotonic()))
        got = {name: not conns[name].closed(timeout=0.05) for name in ("no", "unset")}
        self.assertEqual(got, {"no": True, "unset": True}, "True: the idle connection is still open")
        for name in ("no", "unset"):
            self.assertEqual(conns[name].pap("alice", "alicepw").status_name, "PASS", name)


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
    whatever the connection timeout. Each byte of a partial packet set the
    time of the fragment timeout again, so a packet that got one byte per
    second never expired. All connections start together, the test waits
    past the first check and looks at each of them.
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

    def drip_tacacs(self, source):
        c = self.connect(source=source)
        c.send_raw(struct.pack("!BBBBII", 0xc0, 1, 1, 0, 1, 0xffff))    # the header of a long packet
        return c

    def drip_radius(self, source):
        r = self.radius("radsecret", tcp=True, source=source)
        self.assertEqual(r.access_request("alice", "alicepw", message_authenticator=True).code_name, "Access-Accept")
        r.send_raw(struct.pack("!BBH16x", radius.ACCESS_REQUEST, 2, 4096))    # the header of a long second packet
        return r

    def udp(self, source):
        r = self.radius("radsecret", source=source)
        r.access_request("alice", "alicepw", message_authenticator=True)
        return r

    def test_timeouts_close_the_right_connections(self):
        log_offset = self.daemon.log_end("connection")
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
        # the packets get one byte per second, so last_io stays new
        drip = {
            "tacacs, one byte per second, fragment timeout 2": (self.drip_tacacs("127.0.0.3"), True),
            "radius/tcp, one byte per second, fragment timeout 2": (self.drip_radius("127.0.0.3"), True),
        }
        # the busy connection comes last, so its first check cannot fall within the setup
        busy = self.complete("127.0.0.2")
        tcp["busy, connection timeout 5"] = (busy, False)
        setup_done = time.monotonic()

        want = {name: closed for name, (_, closed) in list(tcp.items()) + list(udp.items()) + list(drip.items())}

        def peer_closed(sock):
            sock.settimeout(0.05)
            try:
                return sock.recv(1, socket.MSG_PEEK) == b""
            except TimeoutError:
                return False
            except ConnectionResetError:
                return True

        def observe():
            got = {name: c.closed(timeout=0.05) for name, (c, _) in tcp.items()}
            got.update({name: peer_closed(c.sock) for name, (c, _) in drip.items()})
            log = self.daemon.read_log("connection", log_offset)
            for name, (r, _) in udp.items():
                got[name] = "CONN-STOP %s %d\n" % r.sock.getsockname()[:2] in log    # the port ends the record
            return got, log

        # wait for the expected closures and for the first check of the busy connection; the margin lets late checks run
        deadline, settled = setup_done + self.PERIODIC + 60, None
        while time.monotonic() < deadline and (settled is None or time.monotonic() < max(settled, setup_done + self.PERIODIC) + 5):
            self.assertEqual(busy.pap("alice", "alicepw").status_name, "PASS")
            for c, _ in drip.values():
                try:
                    c.send_raw(b"\0")
                except (BrokenPipeError, ConnectionResetError):     # closed by the daemon
                    pass
            got, log = observe()
            if settled is None and all(got[name] for name, closed in want.items() if closed):
                settled = time.monotonic()
            time.sleep(1)
        got, log = observe()
        self.assertEqual(got, want, "closed after %.0f s; connection log:\n%s" % (time.monotonic() - start, log))


def resume(pid):
    """SIGCONT pid, which can be gone already."""
    try:
        os.kill(pid, signal.SIGCONT)
    except ProcessLookupError:
        pass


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
        sigstop(pid)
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


def socket_inodes(pid):
    inodes = set()
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    return inodes


def listeners(pid):
    """{(protocol, port): socket inode} of the listening TCP and the UDP sockets of pid (Linux).

    A read of /proc/<pid>/net/udp is one page at a time: a change of the table between two pages can skip a socket.
    So read the tables again until each socket of pid was in one of them.
    """
    table, seen = {}, set()
    for _ in range(50):
        for name, proto, state in (("tcp", "tcp", "0A"), ("tcp6", "tcp", "0A"), ("udp", "udp", "07"),
                                   ("udp6", "udp", "07"), ("unix", None, None)):
            try:
                with open("/proc/%d/net/%s" % (pid, name)) as f:
                    next(f)
                    for line in f:
                        fields = line.split()
                        if proto is None:
                            seen.add(fields[6])
                            continue
                        seen.add(fields[9])
                        if fields[3] == state:
                            table[fields[9]] = (proto, int(fields[1].rsplit(":", 1)[1], 16))
            except (OSError, StopIteration, IndexError):
                pass
        inodes = socket_inodes(pid)
        if inodes <= seen:
            break
    return {table[i]: i for i in inodes if i in table}


def has_caps(*caps):
    """The process has each of caps in its effective set (numbers of linux/capability.h)."""
    with open("/proc/self/status") as f:
        eff = int(next(line for line in f if line.startswith("CapEff:")).split()[1], 16)
    return all(eff >> c & 1 for c in caps)


def drop_cap_fowner():
    """A preexec_fn: CAP_FOWNER leaves the bounding set, so root has no CAP_FOWNER after the exec."""
    if ctypes.CDLL(None, use_errno=True).prctl(24, 3, 0, 0, 0):  # PR_CAPBSET_DROP, CAP_FOWNER
        raise OSError(ctypes.get_errno(), "prctl(PR_CAPBSET_DROP)")


def path_listener_answers(test, path):
    """A PAP login through the "haproxy = yes" listener on path: the peer of a Unix socket has no address for a device."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(path)
        s.sendall(proxy_v2("127.0.0.1", "127.0.0.1"))
        c = Connection(("127.0.0.1", 0), "tactest", sock=s, timeout=10.0)
        c.tls, c.key = False, b"tactest"  # sock= is for TLS sockets; this one is plain
        test.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")


def path_sockets(pid, path):
    """The socket inodes of the listening Unix sockets of pid on path (/proc/<pid>/net/unix)."""
    mine = socket_inodes(pid)
    with open("/proc/%d/net/unix" % pid, "rb") as f:  # a socket name can have any bytes
        return [fields[6].decode() for fields in (line.split() for line in list(f)[1:])
                if len(fields) > 7 and fields[7] == os.fsencode(path) and int(fields[3], 16) & 0x10000
                and fields[6].decode() in mine]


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

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_sighup_keeps_a_path_listener(self):
        """The new image takes over the socket of a path listener: the path keeps the same socket, and it answers."""
        tmp = tempfile.mkdtemp(prefix="tactest-path-", dir="/tmp")  # sun_path has 108 bytes
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "sock")
        d = self.start_daemon(POLICY, spawnd='\tlisten { path = "%s" haproxy = yes mode = 0660 }\n' % path)
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o660)
        before = self.path_socket(d, path)
        path_listener_answers(self, path)
        d.reload()
        self.settle(d)
        self.assertEqual(self.path_socket(d, path), before, "the new image bound a new socket")
        path_listener_answers(self, path)

    def path_socket(self, d, path):
        """The socket inode of the listening Unix socket of spawnd on path."""
        found = path_sockets(d.pid, path)
        self.assertEqual(len(found), 1, "listening sockets of spawnd on %s: %r" % (path, found))
        return found[0]

    def test_sighup_runs_on_when_a_new_listener_does_not_bind(self):
        """The new image does not exit for a new listener that does not bind: the old listeners stay.

        It writes the failed bind() to stderr, as the first image does, and gives up the listener.
        """
        d = self.start_daemon(POLICY)
        pid, before = d.pid, listeners(d.pid)
        with d.connect() as c:  # the worker has read the first configuration: only the new image sees the next one
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        held = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(held.close)
        line = "bind to [127.0.0.1]:%d failed: %s\n" % (held.getsockname()[1], os.strerror(errno.EADDRINUSE))
        d.spawnd = "\tlisten { address = 127.0.0.1 port = %d }\n" % held.getsockname()[1]
        with open(d.stderr_path, "rb") as f:   # not the lines of a failed start attempt
            offset = f.seek(0, os.SEEK_END)
        d.reload()
        with open(d.stderr_path, "rb") as f:
            f.seek(offset)
            text = f.read().decode(errors="replace")
        self.assertIn(line, text)
        self.assertNotIn("is not bound and has no", text)
        self.settle(d)
        self.assertEqual((d.pid, d.proc.poll()), (pid, None))
        self.assertEqual(listeners(d.pid), before, "the kept listener was replaced")
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    @needs_unix_diag
    def test_sighup_keeps_the_connections_queued_for_a_slow_worker(self):
        """The old worker reads its spawnd socket only after the new image started.

        The worker sees the closed connection first and sends SCM_DONE. The
        spawnd socket of the old image was closed, so the kernel discarded the
        queued SCM_ACCEPT messages, and the clients lost their connections.
        """
        d = self.start_daemon(POLICY)
        wait_for(self, d.workers, "no worker")
        ((old, started),) = d.workers().items()
        closed = d.connect()
        self.assertEqual(closed.pap("alice", "alicepw").status_name, "PASS")
        wait_for(self, lambda: connections(d.pid) == 1 and not spawnd_queue(d.pid, old),
                 "the worker did not take the connection")
        fds = len(os.listdir("/proc/%d/fd" % d.pid))
        sigstop(old)
        try:
            closed.close()
            queued = [d.connect() for _ in range(3)]
            wait_for(self, lambda: connections(d.pid) == 4, "spawnd did not pass the connections")
            # the new image starts while the old worker is stopped
            d.reload()
        finally:
            os.kill(old, signal.SIGCONT)
        lost = []
        for c in queued:
            try:
                self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            except (OSError, Closed) as e:
                lost.append(repr(e))
            c.close()
        self.assertEqual(lost, [], "connections lost in the reload")
        wait_for(self, lambda: not alive(old, started), "the old worker did not exit")
        self.settle(d)
        self.assertEqual(len(d.workers()), 1)
        # the new image closes the socket to the old worker
        wait_for(self, lambda: len(os.listdir("/proc/%d/fd" % d.pid)) == fds,
                 "spawnd keeps descriptors of the old image")


@unittest.skipUnless(LINUX, "the workers are found through /proc")
class WorkerEnvironment(DaemonTestCase):
    """A worker that spawnd starts after it set its process title gets the environment of spawnd.

    "setenv" of the configuration can move the environment of spawnd before
    it sets its title. The title must not overwrite the strings of the
    environment that spawnd gives to its workers. A MAVIS backend without
    "setenv" gets the environment of its worker.
    """

    CONFIG = None
    VALUE = b"the value of the environment probe"   # TACTEST_ENV_PROBE, at the end of the environment of spawnd
    # each backend writes the pid of its worker: the module starts a backend again, also in a worker that ends
    BACKEND = POLICY + """
	mavis module = external {
		exec = "/bin/sh" "sh" "-c" 'echo "$$PPID $$TACTEST_ENV_PROBE" >> "$$1" && exec cat > /dev/null' "sh" "$tmp/backend.env"
		childs min = 1
		childs max = 1
	}
"""

    def backend_environment(self, path, worker):
        """The value of TACTEST_ENV_PROBE in the first backend of worker, or None."""
        try:
            with open(path, "rb") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            return None
        return next((value for pid, _, value in (line.partition(b" ") for line in lines) if pid == b"%d" % worker),
                    None)

    def test_backend_of_a_new_worker_gets_the_environment_of_spawnd(self):
        # the setenv moves the environment of spawnd; a killed worker
        d = self.start_daemon(self.BACKEND, check=False, top="setenv TACTEST_TOP = yes\n",
                              env={"TACTEST_ENV_PROBE": self.VALUE.decode()})
        path = os.path.join(d.tmp, "backend.env")
        old = set(d.workers())
        wait_for(self, lambda: all(self.backend_environment(path, pid) is not None for pid in old), "no backend")
        for pid in old:
            self.assertEqual(self.backend_environment(path, pid), self.VALUE, "the backend of the first worker")
        with self.connect(daemon=d) as c:  # spawnd sets its process title
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        for pid in old:
            os.kill(pid, signal.SIGKILL)

        def new_backend():
            for pid in set(d.workers()) - old:
                if self.backend_environment(path, pid) is not None:
                    return pid
            try:
                with d.connect(timeout=2.0) as c:  # spawnd starts a new worker
                    c.pap("alice", "alicepw")
            except (OSError, Closed, ProtocolError):
                select.select([], [], [], 0.2)
            return None

        deadline = time.monotonic() + 10.0
        while (worker := new_backend()) is None:
            self.assertLess(time.monotonic(), deadline, "no backend of a new worker")
        self.assertEqual(self.backend_environment(path, worker), self.VALUE, "the backend of the new worker")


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

    def test_retiring_worker_releases_the_limit(self):
        """After SCM_DYING the listener takes a new client while the retired worker serves its connection."""
        d = self.start_daemon("\tretire limit = 1\n" + POLICY, spawnd=self.SPAWND, check=False)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        select.select([], [], [], 1.5)  # spawnd reads SCM_DYING
        with d.connect(timeout=3.0) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")


@unittest.skipUnless(LINUX and shutil.which("ss"), "the backlog of a listener from ss (Linux)")
class OverloadBacklog(DaemonTestCase):
    """At the user limit, spawnd sets "overload backlog" on each listener, in each overload mode.

    The normal backlog came back only for "overload = queue". With "overload = close",
    the listener kept the small backlog after the limit.
    """

    CONFIG = None
    SPAWND = "\tspawn { instances min = 1 instances max = 1 users min = 1 users max = 1 }\n"

    def backlog(self, d):
        out = subprocess.run(["ss", "-ltnH", "sport = :%d" % d.ports["small"]], stdout=subprocess.PIPE,
                             check=True).stdout.split()
        return int(out[2]) if out else None

    def check_backlog_after_the_limit(self, overload):
        d = self.start_daemon(POLICY, spawnd="\toverload = %s\n" % overload + self.SPAWND,
                              listen={"small": "overload backlog = 8"})
        normal = self.backlog(d)     # Linux takes at most net.core.somaxconn
        if normal <= 8:
            self.skipTest("backlog %d: not above the overload backlog of 8" % normal)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        deadline = time.monotonic() + 5
        while self.backlog(d) != 8 and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertEqual(self.backlog(d), 8, "the backlog at the user limit")
        held.close()
        deadline = time.monotonic() + 5
        while self.backlog(d) != normal and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertEqual(self.backlog(d), normal, "the backlog after the user limit")

    def test_overload_close(self):
        self.check_backlog_after_the_limit("close")

    def test_overload_queue(self):
        self.check_backlog_after_the_limit("queue")


@unittest.skipUnless(LINUX, "the connection count is read through /proc")
@needs_loopback_net
class ListenerEventAtTheUserLimit(DaemonTestCase):
    """spawnd keeps its UDP listener when the user limit comes between two events of one poll.

    One io_poll() call reports a TACACS+ connection and a RADIUS datagram.
    The connection takes the last user slot, and spawnd stops reading its
    listeners (io_clr_i()). io_poll() then found no callback for the
    datagram and unregistered the UDP listener. The next epoll_ctl() for
    the listener failed, and spawnd closed it: no RADIUS over UDP after
    that.
    """

    CONFIG = None
    # three slots: the two RADIUS contexts keep two after the test, the checks after the test need the third
    SPAWND = "\tspawn { instances min = 1 instances max = 1 users min = 1 users max = 3 }\n"

    def wait_connections(self, d, count):
        deadline = time.monotonic() + 5
        while connections(d.pid) != count:
            self.assertLess(time.monotonic(), deadline, "spawnd does not count %d connections" % count)
            select.select([], [], [], 0.02)

    def test_both_listeners_work_after_the_limit(self):
        d = self.start_daemon(RADIUS_POLICY, udp=True, spawnd=self.SPAWND)
        held = [self.connect(daemon=d) for _ in range(2)]
        for t in held:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")
        self.wait_connections(d, 2)
        c = self.radius(RADIUS_SECRET, daemon=d, source=NAS)
        req = radius.Packet(radius.ACCESS_REQUEST)
        req.attributes = [(radius.USER_NAME, b"alice"),
                          (radius.USER_PASSWORD, radius.encrypt_password("alicepw", c.secret, req.authenticator))]
        sigstop(d.pid)
        try:
            last = socket.create_connection(d.addr, timeout=5.0)
            self.addCleanup(last.close)
            c.send_raw(req.encode(c.secret, message_authenticator=True))
        finally:
            os.kill(d.pid, signal.SIGCONT)
        self.wait_connections(d, 3)
        last.close()    # the SCM_DONE of the worker turns the listeners on again
        for t in held:
            t.close()
        reply = radius.Packet.decode(c.recv_raw())
        self.assertEqual(reply.code_name, "Access-Accept", reply)
        # the event order in the batch decides which listener was lost: check both with new clients
        r = self.radius(RADIUS_SECRET, daemon=d, source=NAS).access_request("alice", "alicepw", message_authenticator=True)
        self.assertEqual(r.code_name, "Access-Accept", r)
        with d.connect() as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")


# pidfd_open() and pidfd_getfd() on the architectures with the shared system call numbers (not alpha, not mips)
SYS_PIDFD_OPEN, SYS_PIDFD_GETFD = 434, 438
PIDFD_MACHINES = {"x86_64", "i386", "i686", "aarch64", "armv7l", "armv8l", "s390x", "ppc64", "ppc64le", "riscv64"}
EPOLLIN = 0x001

# epoll finds an entry by the file and the fd number: put the copy of the listener on the fd number of the target
EPOLL_DEL = """
import ctypes, fcntl, os, sys
ep, copy, fd = map(int, sys.argv[1:])
ep = fcntl.fcntl(ep, fcntl.F_DUPFD, max(ep, copy, fd) + 1)
os.dup2(copy, fd)
if ctypes.CDLL(None, use_errno=True).epoll_ctl(ep, 2, fd, None):
    sys.exit("epoll_ctl: " + os.strerror(ctypes.get_errno()))
"""


# LD_PRELOAD for spawnd (the process that the test started) or for its workers (FAIL_IN), after FAIL_AFTER calls and
# FAIL_TIMES times (-1: each time): no epoll watch left (ENOSPC) for each listener, pipe, UDP socket or Unix datagram
# socket with a path, or listen() fails; FAIL_CALLS gets the CLOCK_MONOTONIC time and the fd of each listen() call;
# FAIL_MOD_DELAY: the milliseconds that each epoll_ctl(EPOLL_CTL_MOD) for a pipe (FAIL = "pipe") waits first
FAILING_CALLS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int active, after, times, mod_delay;

__attribute__((constructor)) static void init(void)
{
    const char *parent = getenv("FAIL_PARENT");
    int spawnd = parent && atoi(parent) == getppid();
    active = strcmp(getenv("FAIL_IN"), "worker") ? spawnd : !spawnd;
    after = atoi(getenv("FAIL_AFTER"));
    times = atoi(getenv("FAIL_TIMES"));
    mod_delay = atoi(getenv("FAIL_MOD_DELAY"));
}

static int fail(void)
{
    if (after-- > 0 || !times)
        return 0;
    if (times > 0)
        times--;
    int log = open(getenv("FAIL_COUNT"), O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (log > -1) {
        if (write(log, "x", 1) < 0) {}
        close(log);
    }
    return 1;
}

int epoll_ctl(int ep, int op, int fd, struct epoll_event *e)
{
    static int (*real)(int, int, int, struct epoll_event *);
    if (!real)
        real = (int (*)(int, int, int, struct epoll_event *)) dlsym(RTLD_NEXT, "epoll_ctl");
    struct stat st;
    if (active && op == EPOLL_CTL_MOD && mod_delay && !strcmp(getenv("FAIL"), "pipe") && !fstat(fd, &st)
        && S_ISFIFO(st.st_mode)) {
        struct timespec ts = { mod_delay / 1000, (mod_delay % 1000) * 1000000L };
        nanosleep(&ts, NULL);
    }
    if (active && op == EPOLL_CTL_ADD) {
        const char *what = getenv("FAIL");
        int on = 0;
        socklen_t len = sizeof(on);
        struct sockaddr_un sa;
        socklen_t sa_len = sizeof(sa);
        if (((!strcmp(what, "listener") && !getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &on, &len) && on)
             || (!strcmp(what, "pipe") && !fstat(fd, &st) && S_ISFIFO(st.st_mode))
             || ((!strcmp(what, "udp") || !strcmp(what, "unix")) && !getsockopt(fd, SOL_SOCKET, SO_TYPE, &on, &len)
                 && on == SOCK_DGRAM && !getsockname(fd, (struct sockaddr *) &sa, &sa_len)
                 && (strcmp(what, "udp") ? sa.sun_family == AF_UNIX && sa_len > sizeof(sa.sun_family) && sa.sun_path[0]
                                         : sa.sun_family == AF_INET)))
            && fail()) {
            errno = ENOSPC;
            return -1;
        }
    }
    return real(ep, op, fd, e);
}

int listen(int fd, int backlog)
{
    static int (*real)(int, int);
    if (!real)
        real = (int (*)(int, int)) dlsym(RTLD_NEXT, "listen");
    if (active && !strcmp(getenv("FAIL"), "listen")) {
        struct timespec now;
        char line[48];
        int log = open(getenv("FAIL_CALLS"), O_WRONLY | O_APPEND | O_CREAT, 0600);
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (log > -1) {
            if (write(log, line, snprintf(line, sizeof(line), "%lld.%09ld %d\n", (long long) now.tv_sec, now.tv_nsec, fd)) < 0) {}
            close(log);
        }
        if (fail()) {
            errno = EADDRINUSE;
            return -1;
        }
    }
    return real(fd, backlog);
}
"""


def epoll_set(pid):
    """(epoll fd, {target fd: events}) of the only epoll set of pid."""
    for name in os.listdir("/proc/%d/fd" % pid):
        try:
            if os.readlink("/proc/%d/fd/%s" % (pid, name)) != "anon_inode:[eventpoll]":
                continue
            with open("/proc/%d/fdinfo/%s" % (pid, name)) as f:
                info = f.read()
        except FileNotFoundError:
            continue
        return int(name), {int(fd): int(ev, 16) for fd, ev in re.findall(r"^tfd:\s+(\d+)\s+events:\s+([0-9a-f]+)", info, re.M)}
    raise DaemonError("process %d has no epoll set" % pid)


def listener_fds(pid, port):
    """The fds of pid that listen on the TCP port."""
    table = tcp_table(pid)
    out = set()
    for name in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, name))
        except FileNotFoundError:
            continue
        if target.startswith("socket:[") and table.get(target[8:-1]) == (port, TCP_LISTEN):
            out.add(int(name))
    return out


def fd_copies(pid, *fds):
    """Copies of the fds of pid (pidfd_getfd()); the caller closes them."""
    def syscall(*args):
        n = libc.syscall(*args)
        if n < 0:
            e = ctypes.get_errno()
            if e in (errno.ENOSYS, errno.EPERM, errno.EACCES):     # an old kernel, ptrace or seccomp rules
                raise unittest.SkipTest("syscall %d: %s" % (args[0], os.strerror(e)))
            raise OSError(e, os.strerror(e))
        return n

    if platform.machine() not in PIDFD_MACHINES:
        raise unittest.SkipTest("no system call numbers of pidfd_getfd() for " + platform.machine())
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = syscall(SYS_PIDFD_OPEN, pid, 0)
    copies = []
    try:
        for fd in fds:
            copies.append(syscall(SYS_PIDFD_GETFD, pidfd, fd, 0))
    except BaseException:
        for copy in copies:
            os.close(copy)
        raise
    finally:
        os.close(pidfd)
    return copies


def epoll_del(pid, epfd, fd):
    """Remove fd of pid from the epoll set epfd of pid, as epoll_ctl(EPOLL_CTL_DEL) in pid would."""
    copies = fd_copies(pid, epfd, fd)
    try:
        subprocess.run([sys.executable, "-c", EPOLL_DEL] + [str(n) for n in copies + [fd]], pass_fds=copies, check=True)
    finally:
        for copy in copies:
            os.close(copy)


class FailingCalls:
    """Starts the daemon with the FAILING_CALLS wrapper; the class sets SPAWND and EPOLL."""

    def start_failing(self, what, after, listen=None, body=POLICY, where="spawnd", times=-1, stdin=subprocess.DEVNULL,
                      may_exit=False, mod_delay=0):
        """The daemon, in which FAILING_CALLS fails what after the first calls; the file that gets a byte per failure.

        may_exit: spawnd may exit at the start (the test checks the exit code). mod_delay: FAIL_MOD_DELAY.
        """
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            raise unittest.SkipTest("no C compiler for the wrapper")
        d = Daemon(body, name=self.id().split(".")[-1], spawnd=self.SPAWND, listen=listen, stdin=stdin)
        lib = os.path.join(d.tmp, "failing_calls.so")
        count = os.path.join(d.tmp, "failing_calls")
        with open(lib[:-3] + ".c", "w") as f:
            f.write(FAILING_CALLS)
        subprocess.run([cc, "-shared", "-fPIC", "-o", lib, lib[:-3] + ".c", "-ldl"], check=True)
        d.env.update(self.EPOLL, LD_PRELOAD=lib, FAIL=what, FAIL_IN=where, FAIL_AFTER=str(after), FAIL_TIMES=str(times),
                     FAIL_MOD_DELAY=str(mod_delay), FAIL_PARENT=str(os.getpid()), FAIL_COUNT=count,
                     FAIL_CALLS=count + ".calls",
                     # a gcc build: the wrapper comes before libasan
                     ASAN_OPTIONS=sanitizer_env(d.tmp)["ASAN_OPTIONS"] + ":verify_asan_link_order=0")
        self.track(d)
        d.start(may_exit=may_exit)
        return d, count

    def track(self, d):
        """Stop d after the test as start_daemon(check=False) does: shutdown problems fail the test, a failed test keeps the files."""
        self._scratch.append(d)
        self.addCleanup(self._finish_daemon, d, False)

    def failures(self, count):
        try:
            return os.path.getsize(count)
        except FileNotFoundError:
            return 0

    def listen_calls(self, count):
        """[(CLOCK_MONOTONIC time, fd)] of the listen() calls (FAIL = "listen")."""
        with open(count + ".calls") as f:
            return [(float(t), int(fd)) for t, fd in (line.split() for line in f)]


@unittest.skipUnless(LINUX, "the epoll set of spawnd is read through /proc")
@needs_epoll
class ListenerFailure(FailingCalls, DaemonTestCase):
    """spawnd binds a listener again after an error on it.

    A hangup or an error on a listener made spawnd_cleanup() free the
    listener, but its entry stayed in the listener list, and the list lost
    its last entry instead. A failed epoll_ctl() for a listener made
    io_poll() close it, and spawnd kept the closed fd number. In both cases
    spawnd took no connections on the port after that.
    The tests read the epoll set of spawnd, so they select epoll.
    """

    CONFIG = None
    SPAWND = "\tspawn { instances min = 1 instances max = 1 users min = 1 users max = 1 }\n"
    EPOLL = {"IO_POLL_MECHANISM": "4"}

    def start(self, **kw):
        with unittest.mock.patch.dict(os.environ, self.EPOLL):
            return self.start_daemon(POLICY, spawnd=self.SPAWND, **kw)

    def wait_epoll(self, d, test, msg):
        deadline = time.monotonic() + 5
        while True:
            epfd, targets = epoll_set(d.pid)
            fds = {fd for fd in listener_fds(d.pid, d.port) if fd in targets and test(targets[fd])}
            if fds:
                return epfd, fds
            self.assertLess(time.monotonic(), deadline, msg)
            select.select([], [], [], 0.02)

    def at_the_limit(self, d):
        """Hold the only user slot until spawnd stops reading its listener; the held connection."""
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        epfd, (listener,) = self.wait_epoll(d, lambda ev: not ev & EPOLLIN, "spawnd reads its listener at the user limit")
        return held, epfd, listener

    def check_listener(self, d):
        self.wait_epoll(d, lambda ev: ev & EPOLLIN, "spawnd reads no listener on port %d" % d.port)
        with d.connect() as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")

    def hang_up(self, d, listener):
        (copy,) = fd_copies(d.pid, listener)
        with socket.socket(fileno=copy) as s:
            s.shutdown(socket.SHUT_RD)      # Linux: the listener leaves the LISTEN state, epoll gives EPOLLHUP

    def test_listener_works_after_a_hangup(self):
        d = self.start(listen={"other": ""})
        self.hang_up(d, *listener_fds(d.pid, d.port))
        self.check_listener(d)
        held, _, _ = self.at_the_limit(d)   # the limit reads each entry of the listener list
        held.close()
        self.check_listener(d)
        d.reload()      # SIGHUP passes each listener to the new image (SPAWND_LISTEN_FDS)
        deadline = time.monotonic() + 10    # the reload retires the worker: a new baseline after it is gone
        while len(d.descendants()) > 1 and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertEqual(list(d.descendants()), list(d.workers()), "the retired worker did not exit")
        d.baseline = detect.Baseline(d, since=d.baseline)
        self.check_listener(d)
        with d.connect(listener="other") as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")

    def test_spawnd_exits_if_the_last_listener_cannot_bind_after_a_hangup(self):
        pidfile = self.scratch_file("spawnd.pid", "")
        self.SPAWND += '\tpidfile = "%s"\n' % pidfile
        d = self.start(check=False)
        with open(pidfile) as f:
            self.assertEqual(f.read(), str(d.pid))
        # take the port before spawnd can bind it again
        sigstop(d.pid)
        try:
            self.hang_up(d, *listener_fds(d.pid, d.port))
            other = socket.create_server((d.address, d.port))
            self.addCleanup(other.close)
        finally:
            os.kill(d.pid, signal.SIGCONT)
        self.assertEqual(d.proc.wait(10), EX_TEMPFAIL)
        self.assertFalse(os.path.exists(pidfile), "spawnd left its pid file")

    def test_listener_hangup_at_the_user_limit(self):
        """The new listener takes no connections before a user slot is free ("overload = queue")."""
        d = self.start()
        held, _, listener = self.at_the_limit(d)
        self.hang_up(d, listener)
        self.wait_epoll(d, lambda ev: not ev & EPOLLIN, "spawnd reads no listener on port %d at the limit" % d.port)
        waiting = self.connect(daemon=d)    # spawnd closes it if it reads the listener at the limit
        held.close()
        self.assertEqual(waiting.pap("alice", "alicepw").status_name, "PASS")
        waiting.close()
        self.check_listener(d)

    @needs_wchan
    def test_bind_retry_at_the_user_limit(self):
        """A listener that binds in a "bind retry delay" retry at the limit takes no connections before a user slot is free."""
        other = socket.create_server(("127.0.0.1", free_port("127.0.0.1")))
        self.addCleanup(other.close)
        port = other.getsockname()[1]
        retry = "\tlisten { address = 127.0.0.1 port = %d bind retry delay = 1 }\n" % port
        with unittest.mock.patch.dict(os.environ, self.EPOLL):
            d = self.start_daemon(POLICY, spawnd=self.SPAWND + retry)
        held, _, _ = self.at_the_limit(d)
        other.close()
        wait_for(self, lambda: listener_fds(d.pid, port), "spawnd did not bind the free port again")
        waiting = Connection((d.address, port), d.key, timeout=5.0)
        self.addCleanup(waiting.close)
        # in epoll_wait(), spawnd has made each change of its epoll set
        stop_in_epoll_wait(d.pid)
        try:
            _, targets = epoll_set(d.pid)
            (listener,) = listener_fds(d.pid, port)
        finally:
            os.kill(d.pid, signal.SIGCONT)
        self.assertIn(listener, targets, "the new listener is not in the epoll set")
        self.assertFalse(targets[listener] & EPOLLIN, "spawnd reads the new listener at the user limit")
        held.close()
        self.assertEqual(waiting.pap("alice", "alicepw").status_name, "PASS")
        waiting.close()
        with Connection((d.address, port), d.key, timeout=5.0) as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")

    def test_listener_from_inetd_fails(self):
        """spawnd cannot bind the listener from inetd again: it exits, and inetd starts it again."""
        d = Daemon(POLICY, name=self.id().split(".")[-1], spawnd=self.SPAWND)
        pidfile = os.path.join(d.tmp, "spawnd.pid")
        d.spawnd += '\tpidfile = "%s"\n' % pidfile
        d.port = 0     # no port that another socket can take: the test uses only the listener from inetd
        d.write_config()
        inetd = socket.create_server((d.address, 0))
        self.addCleanup(inetd.close)
        with open(d.stderr_path, "ab") as stderr:
            d.proc = subprocess.Popen([binary(), "-f", d.cfg], stdin=inetd, stdout=stderr, stderr=stderr,
                                      env={**sanitizer_env(d.tmp), **self.EPOLL})
        self.track(d)
        deadline = time.monotonic() + 5
        while True:
            try:
                if epoll_set(d.pid)[1].get(0, 0) & EPOLLIN:
                    break
            except DaemonError:     # no epoll set yet
                pass
            self.assertLess(time.monotonic(), deadline, "spawnd does not read the listener from inetd")
            select.select([], [], [], 0.02)
        d.snapshot()
        self.assertTrue(os.path.exists(pidfile))
        inetd.shutdown(socket.SHUT_RD)
        try:
            self.assertEqual(d.proc.wait(5), EX_TEMPFAIL, d.stderr_tail())
        except subprocess.TimeoutExpired:
            self.fail("spawnd runs on without the listener from inetd")
        self.assertFalse(os.path.exists(pidfile), "spawnd left its pid file")

    def test_listener_works_after_a_failed_epoll_change(self):
        """The listener leaves the epoll set at the limit: the next epoll_ctl() for it fails with ENOENT."""
        d = self.start()
        held, epfd, listener = self.at_the_limit(d)
        epoll_del(d.pid, epfd, listener)
        held.close()    # the worker frees the slot, and spawnd turns on the listener again
        self.check_listener(d)

    def rebind_failing(self, listen=None, what="listener", times=-1):
        """A hangup on the last listener: the registration (or listen()) of each new listener fails."""
        d, count = self.start_failing(what, 1 + len(listen or {}), listen, times=times)
        self.check_listener(d)  # the worker runs: it holds no copy of the listener from the fork
        self.hang_up(d, *listener_fds(d.pid, d.ports["other"] if listen else d.port))
        return d, count

    def test_listener_registration_fails_without_retry(self):
        """spawnd binds the listener again once; it fails again at once, and spawnd exits (no "bind retry delay")."""
        d, count = self.rebind_failing()
        try:
            self.assertEqual(d.proc.wait(5), EX_TEMPFAIL, d.stderr_tail())
        except subprocess.TimeoutExpired:
            self.fail("spawnd binds the listener again without a pause: %d failed registrations" % self.failures(count))
        self.assertEqual(self.failures(count), 1, "only the registration after the immediate bind")

    def test_listener_registration_fails_with_retry(self):
        """After a second failure at once, spawnd binds the listener again each "bind retry delay"."""
        d, count = self.rebind_failing({"other": "bind retry delay = 1"})
        select.select([], [], [], 3)
        self.assertIsNone(d.proc.poll(), d.stderr_tail())
        self.assertLess(self.failures(count), 10, "spawnd binds the listener again without a pause")
        self.assertGreaterEqual(self.failures(count), 3, "spawnd does not bind the listener again")

    def test_listen_fails_without_retry(self):
        """listen() fails for the listener that spawnd binds again: spawnd exits (no "bind retry delay")."""
        d, count = self.rebind_failing(what="listen")
        try:
            self.assertEqual(d.proc.wait(5), EX_TEMPFAIL, d.stderr_tail())
        except subprocess.TimeoutExpired:
            self.fail("spawnd runs on with a listener that does not listen")
        self.assertEqual(self.failures(count), 1)

    def test_listen_fails_with_retry(self):
        """listen() fails once for the listener that spawnd binds again: spawnd binds it again after "bind retry delay"."""
        d, count = self.rebind_failing({"other": "bind retry delay = 1"}, "listen", 1)
        deadline = time.monotonic() + 5
        while not listener_fds(d.pid, d.ports["other"]):
            self.assertLess(time.monotonic(), deadline, "spawnd does not bind the listener again")
            select.select([], [], [], 0.05)
        with d.connect(listener="other") as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")
        self.assertEqual(self.failures(count), 1)
        calls = [t for t, _ in self.listen_calls(count)]    # two listeners at the start, the failed call, the retry
        self.assertGreaterEqual(len(calls), 4)
        self.assertGreaterEqual(calls[3] - calls[2], 0.9, "spawnd calls listen() again before the bind retry delay")

    def test_listen_fails_for_the_listener_from_inetd(self):
        """spawnd cannot bind the listener from inetd again: it exits, and inetd starts it again."""
        inetd = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(inetd.close)
        d, count = self.start_failing("listen", 0, stdin=inetd, may_exit=True)
        try:
            self.assertEqual(d.proc.wait(5), EX_TEMPFAIL, d.stderr_tail())
        except subprocess.TimeoutExpired:
            self.fail("spawnd runs on with a listener from inetd that does not listen")
        self.assertEqual(self.failures(count), 1)
        self.assertEqual([fd for _, fd in self.listen_calls(count)], [0], "not the listener from inetd")

    def test_termination_pipe_registration_fails(self):
        """spawnd cannot see SIGTERM without the pipe: it exits, and does not abort in io_invalid_e().

        The first poll finds the failed watch after spawnd forked a worker: start() waits for the event loop, so it
        sees the exit.
        """
        if daemon_event_loop_waits() is None:
            self.skipTest("the host denies the read of /proc/<pid>/syscall: start() cannot wait for the event loop")
        # the delay holds spawnd before that poll, after its worker started
        d, count = self.start_failing("pipe", 0, may_exit=True, mod_delay=500)
        self.assertEqual(d.exit_code, os.EX_OSERR, d.stderr_tail())
        self.assertEqual(self.failures(count), 1)


@unittest.skipUnless(LINUX, "the wrapper of epoll_ctl() is for Linux")
@needs_epoll
class RemoteWatchFailure(FailingCalls, DaemonTestCase):
    """The remote MAVIS module opens a new UDP socket after io_poll() could not watch its socket.

    A failed epoll_ctl() for the socket called udp_error(), which kept the
    socket: the module sent each request on it, and each one waited for the
    timeout, as no reply could reach the module.
    """

    CONFIG = None
    SPAWND = ListenerFailure.SPAWND
    EPOLL = ListenerFailure.EPOLL

    def peer(self, path=None):
        """A remote MAVIS peer that answers ACK to each request; its port, or the path."""
        sock = socket.socket(socket.AF_UNIX if path else socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(path or ("127.0.0.1", 0))
        sock.settimeout(0.1)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(65536)
                except TimeoutError:
                    continue
                av = dict(line.split(b" ", 1) for line in data.split(b"\n") if b" " in line)
                av[b"6"] = b"ACK"
                sock.sendto(b"".join(b"%s %s\n" % kv for kv in av.items()), addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.addCleanup(sock.close)
        self.addCleanup(t.join)
        self.addCleanup(stop.set)
        return path or sock.getsockname()[1]

    def login(self, what, times, server, local=""):
        """A login through the remote module of a worker in which the first epoll_ctl(EPOLL_CTL_ADD) calls for the socket
        fail; the time it took."""
        d, count = self.start_failing(what, 0, body="""
	mavis module = remote {
		%s
		server { %s }
		timeout = 3
		tries = 2
	}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
	ruleset {
		rule { script { permit } }
	}
""" % (local, server), where="worker", times=times)
        deadline = time.monotonic() + 5
        while not self.failures(count) or not listener_fds(d.pid, d.port):
            self.assertLess(time.monotonic(), deadline, "no worker with a failed registration")
            select.select([], [], [], 0.02)
        start = time.monotonic()
        with d.connect(timeout=10) as t:
            self.assertEqual(t.pap("alice", "pw").status_name, "PASS")
        self.assertEqual(self.failures(count), times)
        return time.monotonic() - start

    def test_new_socket_after_a_failed_watch(self):
        """The watch of the first socket fails: the request goes out on a new socket and gets its answer at once."""
        took = self.login("udp", 1, "address = 127.0.0.1 port = %d" % self.peer())
        self.assertLess(took, 2.5, "the request waited for the timeout of the module")

    def test_new_socket_for_a_retransmission(self):
        """The watch of the socket of the request fails too: the retransmission goes out on a new socket."""
        took = self.login("udp", 2, "address = 127.0.0.1 port = %d" % self.peer())
        self.assertLess(took, 5.5, "the request waited for the timeout of the module")

    def test_new_socket_with_a_path(self):
        """A local address with a path: the new socket binds the same path."""
        tmp = tempfile.mkdtemp(prefix="tactest-", dir="/tmp")     # a unix socket path has at most 107 bytes
        self.addCleanup(shutil.rmtree, tmp)
        server = os.path.join(tmp, "s")
        took = self.login("unix", 1, 'path = "%s"' % self.peer(server), 'local address = "%s"' % os.path.join(tmp, "c"))
        self.assertLess(took, 2.5, "the request waited for the timeout of the module")

    def test_local_address_that_cannot_bind(self):
        """The directory of the local address is missing, so the module has no socket: it registers no fd -1."""
        tmp = tempfile.mkdtemp(prefix="tactest-", dir="/tmp")     # a unix socket path has at most 107 bytes
        self.addCleanup(shutil.rmtree, tmp)
        missing = os.path.join(tmp, "missing")
        with unittest.mock.patch.dict(os.environ, self.EPOLL):
            d = self.start_daemon("""
	mavis module = remote {
		local address = "%s/c"
		server { path = "%s/s" }
	}
	user backend = mavis
	login backend = mavis
	pap backend = mavis
""" % (missing, missing) + POLICY, spawnd=self.SPAWND)
        workers = d.workers()
        self.assertTrue(workers, "no worker")
        select.select([], [], [], 1)
        self.assertEqual(d.workers(), workers, "the worker did not run on")


@unittest.skipUnless(LINUX, "workers are found through /proc")
@needs_unix_diag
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
        """Wait until margin seconds after the next time spawnd flags idle workers dying; the time of the flag after it.

        periodics() in mavis/spawnd_main.c runs once a second and flags them only in a
        second that is a multiple of 8, so the flag comes up to 1 s after that boundary.
        Each run starts 1 s after the start of the last run, so a late run can skip that
        second: then the flag comes 8 s later. No flag comes before the next boundary.
        """
        now = time.time()
        tick = (int(now) // 8 + 1) * 8
        select.select([], [], [], tick + margin - now)
        return tick + 8

    def wait_for(self, condition, timeout, message):
        deadline = time.monotonic() + timeout
        while not condition():
            self.assertLess(time.monotonic(), deadline, message)
            select.select([], [], [], 0.02)

    def stop_idle_worker(self, d, first):
        """A second worker, stopped with no connection before spawnd can flag it dying; None if the stop came too late."""
        # the open connection keeps spawnd from a flag while the new worker starts
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            # until spawnd counts this connection, its title shows 1 too: only a 1 after the 2 comes from SCM_DONE
            self.wait_for(lambda: connections(d.pid) == 2, 5, "spawnd did not count the connection")
            (idle,) = set(d.workers()) - {first}
            flag = self.after_next_tick()
        # spawnd flags only a worker whose SCM_DONE it has read
        self.wait_for(lambda: connections(d.pid) == 1, 5, "spawnd did not count the closed connection")
        with contextlib.suppress(ProcessLookupError):  # a flag can have retired it already
            os.kill(idle, signal.SIGSTOP)
        if time.time() < flag:  # the SIGSTOP came before the flag
            sigstop(idle)
            self.addCleanup(resume, idle)
            return idle
        resume(idle)    # a flag can have come first: let the worker go, as spawnd retires it at a later flag anyway
        self.wait_for(lambda: not alive(idle), 20, "spawnd did not retire the idle worker")
        return None

    def test_connection_while_the_free_worker_may_die(self):
        d = self.start_daemon(POLICY, spawnd=self.SPAWND)
        (first,) = d.workers()
        full = self.connect(daemon=d)
        self.assertEqual(full.pap("alice", "alicepw").status_name, "PASS")
        for _ in range(3):
            idle = self.stop_idle_worker(d, first)
            if idle:
                break
        else:
            self.fail("the test did not stop the idle worker before spawnd flagged it, in 3 tries")

        self.wait_for(lambda: spawnd_queue(d.pid, idle), 20, "spawnd did not send SCM_MAY_DIE to the idle worker")

        c = self.connect(daemon=d, timeout=5.0)
        self.wait_for(lambda: connections(d.pid) == 2, 5, "spawnd did not pass the connection")
        resume(idle)
        try:
            reply = c.pap("alice", "alicepw")
        except (Closed, ConnectionResetError):
            self.fail("spawnd passed the connection to the worker that was told it may die")
        self.assertEqual(reply.status_name, "PASS")

        deadline = time.monotonic() + 5
        while alive(idle) and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertFalse(alive(idle), "the idle worker was not told it may die")
        d.baseline = detect.Baseline(d, since=d.baseline)
        full.close()
        c.close()
        retire_idle_workers(self, d)


def ptrace_allowed():
    """False with Yama "ptrace_scope = 3": it refuses each attach, also in a user namespace."""
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope") as f:
            return f.read().strip() != "3"
    except FileNotFoundError:
        return True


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

    def login_and_wait_for_done(self, d):
        """A login, then spawnd reads its SCM_DONE, and so the SCM_MAX that the worker sent before on that socket.

        A spawnd that read no SCM_MAX stops at a worker exit with 78 ("config_read" in periodics()).
        """
        self.login_within(d, 10, "no login before the change")
        with d.connect(timeout=10.0) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            wait_for(self, lambda: connections(d.pid) > 0, "spawnd did not count the connection")
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")

    def write(self, path, text):
        with open(path + ".new", "w") as f:
            f.write(text)
        os.replace(path + ".new", path)

    def break_and_fix(self, d, log, path, bad, good, bad_cfg=False):
        """Write bad to path and end the workers. The new workers read bad and exit with 78: spawnd must log such an
        exit, and with bad_cfg the SCM_BAD_CFG of a worker, and run on. Then write good: a new worker serves.

        A connection only makes spawnd start a new worker: a reply timeout does not show that a worker read bad, and
        periodics() can reap a worker before spawnd reads its SCM_BAD_CFG.
        """
        self.login_and_wait_for_done(d)
        self.write(path, bad)
        for pid in d.workers():
            os.kill(pid, signal.SIGKILL)
        wanted = [b"terminated with a configuration error (exit code 78)"]
        if bad_cfg:
            wanted.append(b"Child reported fatal configuration problem.")
        deadline = time.monotonic() + 20
        while not all(any(w in m for m in log.messages) for w in wanted):
            self.assertIsNone(d.proc.poll(), "the master exited:\n" + self.messages(log))
            self.assertLess(time.monotonic(), deadline, "spawnd did not log %r:\n%s" % (wanted, self.messages(log)))
            try:
                with d.connect(timeout=2.0) as c:
                    self.assertNotEqual(c.pap("alice", "alicepw").status_name, "PASS", "a worker served with bad")
            except (OSError, Closed, ProtocolError):
                pass
            select.select([], [], [], 0.5)
        self.write(path, good)
        self.login_within(d, 10, "no login after the file was fixed")
        select.select([], [], [], 1.5)  # periodics() of spawnd reaps the last workers that read bad
        self.assertIsNone(d.proc.poll(), "the master exited:\n" + self.messages(log))

    @staticmethod
    def messages(log):
        return b"\n".join(log.messages).decode("utf-8", "replace")

    @needs_syslog
    def test_worker_with_a_configuration_error_does_not_stop_the_service(self):
        """parse_file() exits with EX_CONFIG and sends nothing to spawnd."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        addresses = self.scratch_file("addresses", "127.0.0.3\n")
        d = self.start_daemon(POLICY + '\tdevice filenas {\n\t\taddress file = "%s"\n\t\tkey = filekey\n\t}\n' % addresses,
                              check=False)
        self.break_and_fix(d, log, addresses, "no-address\n", "127.0.0.3\n")

    @needs_syslog
    @unittest.skipUnless(shutil.which("strace") and ptrace_allowed(), "strace, and ptrace that Yama allows")
    def test_new_workers_that_exit_before_the_hand_over_do_not_stop_the_service(self):
        """spawnd exited with EX_TEMPFAIL (75) when no new worker took the connection: "Giving up".

        strace makes each sendmsg() of the master fail with ECONNREFUSED, the error for a new worker that exited
        before the hand-over. A new worker reads the bad file and exits; spawnd logs that exit (exit code 78) to syslog.
        """
        if syslog_outside(self):
            return
        log = Syslog(self)
        addresses = self.scratch_file("addresses", "127.0.0.3\n")
        d = self.start_daemon(POLICY + '\tdevice filenas {\n\t\taddress file = "%s"\n\t\tkey = filekey\n\t}\n' % addresses,
                              check=False)
        self.login_and_wait_for_done(d)
        self.write(addresses, "no-address\n")
        for pid in d.workers():
            os.kill(pid, signal.SIGKILL)
        tracer = subprocess.Popen(["strace", "-o", os.devnull, "-e", "trace=sendmsg", "-e",
                                   "inject=sendmsg:error=ECONNREFUSED", "-p", str(d.pid)],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(tracer.wait)
        self.addCleanup(tracer.terminate)
        self.assertIn(b"attached", tracer.stderr.readline())
        self.assertRejected(daemon=d, timeout=15.0)
        wait_for(self, lambda: any(b"Giving up" in m for m in log.messages), "spawnd did not give up on the connection")
        tracer.terminate()
        tracer.wait()
        select.select([], [], [], 0.5)  # the master exited at once after "Giving up"
        self.assertIsNone(d.proc.poll(), "the master exited:\n" + b"\n".join(log.messages).decode("utf-8", "replace"))
        wait_for(self, lambda: any(b"terminated with a configuration error (exit code 78)" in m for m in log.messages),
                 "spawnd did not log the exit of a new worker")
        self.write(addresses, "127.0.0.3\n")
        self.login_within(d, 10, "no login after the file was fixed")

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

    @needs_syslog
    def test_worker_with_a_syntax_error_does_not_stop_the_service(self):
        """cfg_read_config() sends SCM_BAD_CFG to spawnd before it exits with EX_CONFIG."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(POLICY, check=False)
        good = d.config_text()
        self.break_and_fix(d, log, d.cfg, good.replace("ruleset {", "no such directive\n\truleset {", 1), good, bad_cfg=True)


SCM_ACCEPT = 6       # enum scm_token in mavis/scm.h


@unittest.skipUnless(LINUX, "the process states are read from /proc")
@needs_syslog
class ConfigurationErrorBeforeTheFirstWorker(DaemonTestCase):
    """Before the first SCM_MAX, only a worker of this spawnd image that exits with 78 stops spawnd.

    periodics() in mavis/spawnd_main.c stopped spawnd at any child that exited with 78 before a worker had read
    the configuration. After a SIGHUP, that was also a worker of the earlier image, which the new image did not
    start. The new image remembers the workers that it starts before the first SCM_MAX until it reaps them.
    "instances min = 0": the new image starts no worker of its own, so no SCM_MAX can come first.
    """

    CONFIG = None
    hook = None

    def script(self, name, text):
        return self.scratch_file(name, "#!/bin/sh\n" + text, 0o755)

    def messages(self):
        return b"\n".join(self.log.messages).decode("utf-8", "replace")

    def logged(self, text):
        return any(text.encode() in m for m in self.log.messages)

    def wait_logged(self, d, text):
        wait_for(self, lambda: self.logged(text) or d.proc.poll() is not None, "spawnd did not log: " + text)
        self.assertTrue(self.logged(text), "spawnd exited with code %s before it logged: %s\n%s"
                        % (d.proc.returncode, text, self.messages()))

    def counted_worker(self, code):
        """A worker program that writes its pid to <files>/run-N (N = 0 for the first run), waits for its connection
        (SCM_ACCEPT), and exits with the value of the Python expression code, for example "78 if n == 0 else 71".

        The wait makes each hand-over succeed: spawnd starts exactly one worker for each connection.
        """
        files = os.path.dirname(self.scratch_file("placeholder", ""))
        program = self.scratch_file("worker.py", (
            "import os, socket, struct\n"
            "files, n = %r, 0\n"
            "while True:\n"
            "    try:\n"
            "        os.mkdir('%%s/run-%%d.d' %% (files, n))\n"
            "        break\n"
            "    except FileExistsError:\n"
            "        n += 1\n"
            "with open('%%s/run-%%d.new' %% (files, n), 'w') as f:\n"
            "    f.write('%%d\\n' %% os.getpid())\n"
            "os.rename('%%s/run-%%d.new' %% (files, n), '%%s/run-%%d' %% (files, n))\n"
            "s = socket.socket(fileno=0)\n"
            "s.settimeout(30)\n"
            "while True:\n"
            "    data, ancillary = s.recvmsg(8192, socket.CMSG_SPACE(64))[:2]\n"
            "    for level, kind, fds in ancillary:\n"
            "        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:\n"
            "            for i in range(0, len(fds) - len(fds) %% 4, 4):\n"
            "                os.close(struct.unpack('i', fds[i:i + 4])[0])\n"
            "    if not data or struct.unpack('i', data[:4])[0] == %d:\n"
            "        break\n"
            "os._exit(%s)\n" % (files, SCM_ACCEPT, code)))
        path = self.script("worker.sh", "exec %s -I %s\n" % (shlex.quote(sys.executable), shlex.quote(program)))
        return files, path

    def needs_hook(self):
        """Skip without a C compiler for the hook, before syslog_outside(): a skip in the namespace is a failure."""
        from test_radius_udp_queue import c_compiler
        if not c_compiler():
            self.skipTest("no C compiler for the LD_PRELOAD hook")

    def start_held(self, script, instances_max=2, **kw):
        """spawnd with the waitpid() hold: it reaps no child until release_reap()."""
        from test_radius_udp_queue import SpawndHook
        self.hook = SpawndHook(self)
        spawnd = '\tspawn { instances min = 0 instances max = %d exec = "%s" }\n' % (instances_max, script)
        d = self.hook.start_daemon(POLICY, check=False, first_worker=False, spawnd=spawnd, **kw)
        with open(self.hook.path("hold-waitpid"), "w") as f:
            f.write("%d\n" % d.pid)
        self.addCleanup(self.release_reap)
        return d

    def release_reap(self):
        if self.hook and os.path.exists(self.hook.path("hold-waitpid")):
            os.remove(self.hook.path("hold-waitpid"))

    def zombie(self, d, files, n, code):
        """The pid of run n of the worker, after it has exited with code and spawnd did not reap it."""
        pid_file = os.path.join(files, "run-%d" % n)
        wait_for(self, lambda: os.path.exists(pid_file) or d.proc.poll() is not None, "spawnd did not start run %d" % n)
        self.assertIsNone(d.proc.poll(), "spawnd exited:\n" + self.messages())
        with open(pid_file) as f:
            pid = int(f.read())
        self.assertEqual(proc_stat(pid)[1], d.pid)
        wait_for(self, lambda: (proc_stat(pid) or ("X",))[0] in ("Z", "X"), "worker %d did not exit" % pid)
        wait_for(self, lambda: os.path.exists(self.hook.path("waitpid-held")), "the hook did not hold a reap")
        self.assertEqual((proc_stat(pid) or ("X",))[0], "Z", "spawnd reaped worker %d" % pid)
        with open("/proc/%d/stat" % pid) as f:      # field 52: the exit status of the zombie, as waitpid() gives it
            status = int(f.read().rsplit(")", 1)[1].split()[49])
        self.assertEqual(os.waitstatus_to_exitcode(status), code, "exit code of run %d" % n)
        return pid

    def assert_exit_for(self, d, pid):
        self.release_reap()
        try:
            self.assertEqual(d.proc.wait(timeout=10), 78, self.messages())
        except subprocess.TimeoutExpired:
            self.fail("spawnd did not exit after the reap of worker %d:\n%s" % (pid, self.messages()))
        line = "child (pid %d) terminated with to a configuration error, terminating too." % pid
        wait_for(self, lambda: self.logged(line), "spawnd did not log: " + line)
        self.assertIn(line.encode(), self.log.messages[-1])

    def restart(self, d):
        """SIGHUP with a new pid file: wait for that file of the new image, without a connection."""
        pid_file = os.path.join(d.tmp, "image2.pid")
        d.spawnd += '\tpid-file = "%s"\n' % pid_file
        d.write_config()
        hup = 1 << (signal.SIGHUP - 1)      # caught and blocked: spawnd_setup_signals() ran, periodics() takes it
        wait_for(self, lambda: signal_masks(d.pid)["SigCgt"] & signal_masks(d.pid)["SigBlk"] & hup, "no SIGHUP handler")
        os.kill(d.pid, signal.SIGHUP)
        wait_for(self, lambda: os.path.exists(pid_file) or d.proc.poll() is not None, "no new image", timeout=20)
        self.assertIsNone(d.proc.poll(), "spawnd exited after SIGHUP:\n" + self.messages())

    def test_worker_of_the_earlier_image_does_not_stop_spawnd(self):
        """A worker of image 1 reads a bad configuration after the SIGHUP: image 2 logs its exit and serves."""
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        files = os.path.dirname(self.scratch_file("include.cfg", "\tuser alice { password pap = clear alicepw }\n"))
        include = os.path.join(files, "include.cfg")
        # the first worker of image 1 waits for "release" before it runs the daemon
        script = self.script("worker.sh", 'cd %s || exit 1\nif mkdir first 2>/dev/null; then\n'
                             '\techo $$ > held.new && mv held.new held.pid\n'
                             '\twhile [ ! -e release ]; do sleep 0.05; done\n'
                             'fi\nexec %s "$@"\n' % (shlex.quote(files), shlex.quote(binary())))
        body = '\tinclude = "%s"\n\truleset {\n\t\trule { script { permit } }\n\t}\n' % include
        d = self.start_daemon(body, check=False, first_worker=False,
                              spawnd='\tspawn { instances min = 0 instances max = 2 exec = "%s" }\n' % script)
        self.addCleanup(lambda: open(os.path.join(files, "release"), "w").close())     # before the stop of spawnd
        with d.connect(timeout=10.0):       # spawnd starts the first worker for it
            wait_for(self, lambda: os.path.exists(os.path.join(files, "held.pid")), "spawnd did not start a worker")
        with open(os.path.join(files, "held.pid")) as f:
            held = int(f.read())

        self.restart(d)
        self.assertEqual(proc_stat(held)[1], d.pid, "the worker of image 1 is not a child of image 2")

        self.scratch_file("include.cfg", "\tno such directive\n")
        open(os.path.join(files, "release"), "w").close()
        self.wait_logged(d, "child (pid %d) terminated with a configuration error (exit code 78)" % held)
        self.assertIsNone(d.proc.poll(), "spawnd exited:\n" + self.messages())

        self.scratch_file("include.cfg", "\tuser alice { password pap = clear alicepw }\n")
        with d.connect(timeout=10.0) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    def test_worker_of_the_new_image_stops_spawnd(self):
        """After the SIGHUP, the first worker of image 2 exits with 78: spawnd exits 78."""
        self.needs_hook()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        files, script = self.counted_worker("78")
        d = self.start_held(script)
        self.restart(d)
        with d.connect(timeout=10.0):
            pid = self.zombie(d, files, 0, 78)
        self.assert_exit_for(d, pid)

    def test_worker_whose_socket_spawnd_closed_still_stops_spawnd(self):
        """Worker A exits with 78; a send to it fails and spawnd drops its context before the reap: spawnd exits 78."""
        self.needs_hook()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        files, script = self.counted_worker("78 if n == 0 else 71")
        d = self.start_held(script)
        with d.connect(timeout=10.0):
            a = self.zombie(d, files, 0, 78)
        self.assertFalse(self.logged("Connection refused"), self.messages())
        with d.connect(timeout=10.0):       # spawnd sends to A, drops its context and starts B
            self.wait_logged(d, "pid: %d: Connection refused" % a)
            self.zombie(d, files, 1, 71)
        self.assertIsNone(d.proc.poll(), "spawnd did not wait for the reap:\n" + self.messages())
        self.assert_exit_for(d, a)

    def more_workers_than_instances_max(self, fatal):
        """10 workers exit before a reap, run fatal with 78, the others with 71: spawnd still knows run fatal."""
        self.needs_hook()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        files, script = self.counted_worker("78 if n == %d else 71" % fatal)
        d = self.start_held(script, instances_max=2)
        pids = []
        for n in range(10):     # more than the 8 pids that the set has room for at first
            with d.connect(timeout=10.0):
                pids.append(self.zombie(d, files, n, 78 if n == fatal else 71))
        self.assertEqual([proc_stat(pid)[0] for pid in pids], ["Z"] * 10, "spawnd reaped a worker")
        self.assertIsNone(d.proc.poll(), "spawnd did not wait for the reap:\n" + self.messages())
        self.assert_exit_for(d, pids[fatal])

    def test_more_workers_than_instances_max_the_first_exits_78(self):
        self.more_workers_than_instances_max(0)

    def test_more_workers_than_instances_max_the_last_exits_78(self):
        self.more_workers_than_instances_max(9)

    def test_ignored_sigchld_of_the_caller(self):
        """spawnd starts with SIGCHLD ignored: it still reaps its workers, and the exit with 78 stops it."""
        self.needs_hook()
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        files, script = self.counted_worker("78")
        d = self.start_held(script, preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN))
        with open("/proc/%d/status" % d.pid) as f:      # the mask of ignored signals: SIGCHLD again by default
            ignored = int(next(line for line in f if line.startswith("SigIgn:")).split()[1], 16)
        self.assertFalse(ignored & (1 << (signal.SIGCHLD - 1)), "spawnd ignores SIGCHLD")
        with d.connect(timeout=10.0):
            pid = self.zombie(d, files, 0, 78)
        self.assert_exit_for(d, pid)


def pending(pid):
    return signal_masks(pid)["ShdPnd"]


def wait_for(test, condition, message, timeout=10):
    """message: a text, or a function that gives the text at the end of the wait."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            test.fail(message() if callable(message) else message)
        select.select([], [], [], 0.02)


def retire_idle_workers(test, d):
    """spawnd retires idle workers down to "instances min" (1): only the workers that go in this wait leave the census.

    The census cannot tell this retirement from a kill in the same wait.
    """
    if d.proc.poll() is not None:
        return
    live = d.workers()
    d.baseline.processes.update(live)  # the census also checks the workers that started after the baseline
    before = set(d.baseline.workers) | set(live)
    wait_for(test, lambda: d.users() == 0 and len(d.workers()) == 1,
             lambda: "spawnd did not retire the idle workers: %d users, workers %r" % (d.users(), sorted(d.workers())),
             timeout=20)  # periodics() retires a worker each 8 s
    gone = before - set(d.workers())
    test.assertLessEqual(len(gone), len(before) - 1, "more workers went than spawnd retires: %r" % sorted(gone))
    for pid in gone:
        d.baseline.forget(pid)


class SignalWhileLogging(DaemonTestCase):
    """SIGTERM while the master waits in syslog(): the master logs "SIGTERM: exiting" and exits.

    The test runs again in a user and mount namespace where /dev/log is a socket of the test. When the test stops
    reading that socket, the next syslog() call of the master waits, with the lock of syslog() held.
    """

    CONFIG = None

    @needs_syslog
    @needs_wchan
    def test_sigterm_while_the_master_logs(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(POLICY, check=False)
        wait_for(self, d.workers, "no worker")
        (worker,) = d.workers()
        log.pause()
        # the master logs the end of the worker
        os.kill(worker, signal.SIGKILL)
        wait_for(self, lambda: wchan(d.pid) == "unix_wait_for_peer", "the master did not wait in syslog()")
        os.kill(d.pid, signal.SIGTERM)
        wait_for(self, lambda: not pending(d.pid) & (1 << (signal.SIGTERM - 1)), "the master did not take SIGTERM")
        log.resume()
        try:
            self.assertEqual(d.proc.wait(STOP_TIMEOUT), 0)
        except subprocess.TimeoutExpired:
            self.fail("the master did not exit after SIGTERM (wchan %s)" % wchan(d.pid))
        wait_for(self, lambda: any(b"SIGTERM: exiting" in m for m in log.messages), "no log line of the exit")


@unittest.skipUnless(LINUX, "the signal masks are read from /proc")
class SigtermDuringRestart(DaemonTestCase):
    """SIGTERM while SIGHUP restarts the master and SIGTERM is blocked: the new image ends on it.

    The test stops the master while catchhup() blocks SIGTERM, then sends SIGTERM: the signal waits for the new image.
    """

    CONFIG = None
    HUP = 1 << (signal.SIGHUP - 1)
    TERM = 1 << (signal.SIGTERM - 1)
    USR1 = 1 << (signal.SIGUSR1 - 1)

    def in_catchhup(self, pid):
        masks = signal_masks(pid)
        # execve() resets the SIGTERM handler; catchhup() leaves SIGUSR1 unblocked, a fork() of the new image does not
        return masks["SigBlk"] & masks["SigCgt"] & self.TERM and not masks["SigBlk"] & self.USR1

    def stopped(self, code):
        """A python process that runs code and then stops itself; killed when the test ends."""
        p = subprocess.Popen([sys.executable, "-c", "import os, signal, sys\n%s\nos.kill(os.getpid(), signal.SIGSTOP)"
                              % code])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        wait_for(self, lambda: proc_stat(p.pid)[0] == "T", "the process did not stop")
        return p.pid

    def test_in_catchhup(self):
        """in_catchhup() is true only for SIGTERM caught and blocked, with SIGUSR1 not blocked."""
        catch = "signal.signal(signal.SIGTERM, lambda *a: None)\n"
        # not SIG_BLOCK: the test runner can block signals
        block = "signal.pthread_sigmask(signal.SIG_SETMASK, [%s])\n"
        # the mask stays across execve(), the handler does not
        after_execve = "os.execv(sys.executable, [sys.executable, '-c', %r])" % (
            "import os, signal\nos.kill(os.getpid(), signal.SIGSTOP)")
        cases = {
            "catchhup()": (catch + block % "signal.SIGTERM", True),
            "after execve()": (catch + block % "signal.SIGTERM" + after_execve, False),
            "all signals blocked": (catch + block % "*signal.valid_signals()", False),
            "SIGTERM not blocked": (catch + block % "", False),
        }
        for name, (code, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(bool(self.in_catchhup(self.stopped(code))), expected)

    def took_sighup(self, pid):
        masks = signal_masks(pid)
        # SIGTERM blocked: in catchhup(), or in the new image before spawnd_main() unblocks it
        return masks["SigBlk"] & self.TERM or not masks["ShdPnd"] & self.HUP

    def sigterm_while_blocked(self):
        """Start a daemon, restart it and send SIGTERM while the master blocks it; the daemon, or None if too late."""
        d = self.start_daemon(POLICY, check=False)
        wait_for(self, d.workers, "no worker")
        (worker,) = d.workers()
        # wait_for_servers() waits up to 1 s for the stopped worker
        sigstop(worker)
        os.kill(d.pid, signal.SIGHUP)
        # spawnd takes SIGHUP in a second that is a multiple of 8
        wait_for(self, lambda: self.took_sighup(d.pid), "the master did not take SIGHUP", 20)
        try:
            sigstop(d.pid)
            # the stop came before catchhup() blocked SIGTERM, or after execve()
            if not self.in_catchhup(d.pid):
                return None
            os.kill(d.pid, signal.SIGTERM)
        finally:
            os.kill(d.pid, signal.SIGCONT)
        return d

    def test_sigterm_before_the_new_image(self):
        for _ in range(3):
            d = self.sigterm_while_blocked()
            if d:
                break
        else:
            self.fail("the master was not in catchhup() with SIGTERM blocked when the test stopped it, 3 times")
        try:
            # spawnd_main() of the new image unblocks SIGTERM first: the default action ends it
            self.assertEqual(d.proc.wait(STOP_TIMEOUT), -signal.SIGTERM)
        except subprocess.TimeoutExpired:
            self.fail("the master did not exit after SIGTERM")


class SigtermBeforeExecv(DaemonTestCase):
    """SIGTERM to a new worker before execv(): the worker ends, and the master keeps running.

    The new worker has the SIGTERM handler of the master until execv(). The working directory does not exist, so
    chdir() fails: the worker logs before execv() and waits in syslog() while the test does not read /dev/log.
    """

    CONFIG = None
    SPAWND = ("\tspawn { instances min = 1 instances max = 2 users min = 1 users max = 1"
              " working directory = /nonexistent-tactest }\n")

    @staticmethod
    def in_syslog(pid):
        try:
            return wchan(pid) == "unix_wait_for_peer"
        except FileNotFoundError:
            return False

    @staticmethod
    def passed(d, worker):
        """spawnd sent the connection to worker: SCM_SECRET waits from before fork(), so also spawnd closed its copy."""
        return spawnd_queue(d.pid, worker) and all(state == TCP_LISTEN for port, state in tcp_fds(d.pid) if port == d.port)

    @needs_syslog
    @needs_unix_diag
    @needs_wchan
    def test_sigterm_to_a_worker_before_execv(self):
        if syslog_outside(self):
            return
        log = Syslog(self)
        d = self.start_daemon(POLICY, spawnd=self.SPAWND, check=False)
        held = self.connect(daemon=d)
        self.assertEqual(held.pap("alice", "alicepw").status_name, "PASS")
        (first,) = d.workers()
        log.pause()
        # the first worker is full: spawnd forks a second one for this connection
        self.connect(daemon=d)
        wait_for(self, lambda: [p for p in d.workers() if p != first and self.in_syslog(p)],
                 "the new worker did not wait in syslog() before execv()")
        (new,) = set(d.workers()) - {first}
        # a failed handoff would go to a replacement worker, which then holds the last slot
        wait_for(self, lambda: self.passed(d, new), "spawnd did not pass the connection to the new worker")
        os.kill(new, signal.SIGTERM)
        wait_for(self, lambda: not alive(new), "the new worker did not end on SIGTERM before execv()")
        log.resume()
        end = b"child (pid %d) terminated abnormally (signal %d)" % (new, signal.SIGTERM)
        wait_for(self, lambda: any(end in m for m in log.messages),
                 "the master did not log the SIGTERM end of the worker")
        deadline = time.monotonic() + 10
        while True:     # spawnd forks a new worker for this connection
            self.assertIsNone(d.proc.poll(), "the master exited after SIGTERM to a worker:\n" + d.stderr_tail())
            try:
                with d.connect(timeout=2.0) as c:
                    if c.pap("alice", "alicepw").status_name == "PASS":
                        break
            except (OSError, Closed, ProtocolError):
                pass
            self.assertLess(time.monotonic(), deadline, "no login after SIGTERM to a worker\n" + d.stderr_tail())
            select.select([], [], [], 0.1)


class WorkingDirectory(DaemonTestCase):
    """spawnd "working directory = <dir>": the worker starts in that directory."""

    CONFIG = None

    @unittest.skipUnless(LINUX, "reads the directory of the worker from /proc")
    def test_worker_directory(self):
        work = tempfile.mkdtemp(prefix="tactest-cwd-")
        self.addCleanup(os.rmdir, work)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n")
        # after a login, the worker runs its own program
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        (worker,) = d.workers()
        self.assertEqual(os.readlink(f"/proc/{worker}/cwd"), os.path.realpath(work))


# set in the mount namespace of the RelativeProgramPath.test_absolute_paths_stalled_* tests
MOUNT_NAMESPACE = "TACTEST_MOUNT_NAMESPACE"
# set in the namespace of test_fuse_probe_unusable_device, where /dev/fuse is /dev/null
FUSE_UNUSABLE = "TACTEST_FUSE_UNUSABLE"
# a FUSE file system that holds its requests on demand
FUSE_STALL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tactest", "fuse_stall.py")
# set in the namespace of the RelativeProgramPath.test_caps_* tests: spawnd has ambient capabilities there
CAPS_NAMESPACE = "TACTEST_CAPS_NAMESPACE"
DROPCAPS_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tactest", "dropcaps.c")
# in the namespace of caps_namespace(syslog=True): the socket to mount on /dev/log
CAPS_SYSLOG = "TACTEST_CAPS_SYSLOG"


def bind_mount(test, source, target):
    """Mount source on target until the end of test (a mount namespace with CAP_SYS_ADMIN)."""
    libc = ctypes.CDLL(None, use_errno=True)
    MS_BIND, MNT_DETACH = 4096, 2
    if libc.mount(source.encode(), target.encode(), None, MS_BIND, None):
        raise OSError(ctypes.get_errno(), "mount %s on %s" % (source, target))
    test.addCleanup(libc.umount2, target.encode(), MNT_DETACH)


def cap_eff(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(next(line for line in f if line.startswith("CapEff:")).split()[1], 16)


class RelativeProgramPath(DaemonTestCase):
    """spawnd started with a relative program path: the workers and the image after SIGHUP run that program."""

    CONFIG = None

    def scratch(self):
        """files_dir() of the test, with a directory work in it."""
        top = os.path.realpath(self.files_dir())     # realpath: /proc/<pid>/exe has no links
        work = os.path.join(top, "work")
        os.mkdir(work)
        return top, work

    def copy_program(self, top, name):
        """A copy of the program in top/name; top/lib for its $ORIGIN/../lib."""
        if not os.path.lexists(os.path.join(top, "lib")):
            os.symlink(os.path.join(prefix(), "lib"), os.path.join(top, "lib"))
        os.mkdir(os.path.join(top, name))
        path = os.path.join(top, name, self.PROGRAM)
        shutil.copy2(binary(self.PROGRAM), path)
        return path

    def exe(self, d):
        """The program files of spawnd and of its workers (Linux)."""
        return os.readlink(f"/proc/{d.pid}/exe"), {os.readlink(f"/proc/{pid}/exe") for pid in d.workers()}

    def login(self, d):
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS", d.stderr_tail())

    def logs_in(self, d):
        """A login works now (False if no worker takes the connection)."""
        try:
            with d.connect(timeout=3.0) as c:
                return c.pap("alice", "alicepw").status_name == "PASS"
        except (OSError, Closed, ProtocolError):
            return False

    def reload(self, d):
        """SIGHUP, and a login to the new image: its worker serves. Returns when the workers of the old image are gone."""
        old = d.workers()
        d.reload()
        self.login(d)
        wait_for(self, lambda: not any(alive(pid, start) for pid, start in old.items()), "a worker of the old image is left")
        for pid in old:
            d.baseline.forget(pid)

    def test_working_directory(self):
        """Start as ./tac_plus-ng in sbin, with a "working directory": the workers start, also after SIGHUP."""
        _, work = self.scratch()
        sbin = os.path.dirname(binary(self.PROGRAM))
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n",
                              cwd=sbin, path="./" + self.PROGRAM)
        self.login(d)
        self.reload(d)
        if LINUX:
            self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {work})

    def test_link_with_another_name(self):
        """Start as ./other-name, a link to the program, with a "working directory": the workers read the section other-name."""
        top, work = self.scratch()
        os.symlink(binary(self.PROGRAM), os.path.join(top, "other-name"))
        template = self.TEMPLATE.replace("id = %s {" % self.PROGRAM, "id = other-name {")
        self.assertNotEqual(template, self.TEMPLATE)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", template=template,
                              cwd=top, path="./other-name")
        self.login(d)
        self.reload(d)
        if LINUX:   # workers() finds the processes by the name of the link
            self.assertTrue(d.workers(), d.descendants())

    @unittest.skipUnless(LINUX, "reads the program files of the processes from /proc")
    def test_directory_link_switch(self):
        """Start as live/tac_plus-ng, live a link to a directory: after a switch of the link, SIGHUP starts the new program."""
        top, _ = self.scratch()
        programs = {name: self.copy_program(top, name) for name in ("v1", "v2")}
        os.symlink("v1", os.path.join(top, "live"))
        d = self.start_daemon(POLICY, cwd=top, path=os.path.join("live", self.PROGRAM))
        self.login(d)
        self.assertEqual(self.exe(d), (programs["v1"], {programs["v1"]}))
        os.symlink("v2", os.path.join(top, "live.new"))
        os.replace(os.path.join(top, "live.new"), os.path.join(top, "live"))
        self.reload(d)
        self.assertEqual(self.exe(d), (programs["v2"], {programs["v2"]}))

    def test_double_slash(self):
        """Start as <sbin>//tac_plus-ng, an absolute path with a double slash: the workers and the image after SIGHUP
        use it as given."""
        sbin = os.path.dirname(binary(self.PROGRAM))
        d = self.start_daemon(POLICY, cwd=sbin, path=sbin + "//" + self.PROGRAM)
        self.login(d)
        self.reload(d)

    def test_exec_script(self):
        """"exec" names a script in the start directory that changes to / and runs the program next to its $0: $0 is
        the absolute path."""
        top, _ = self.scratch()
        sbin = os.path.dirname(self.copy_program(top, "sbin"))
        script = os.path.join(sbin, "script")
        with open(script, "w") as f:
            f.write('#!/bin/sh\ncd / && exec "${0%/*}/' + self.PROGRAM + '" "$@"\n')
        os.chmod(script, 0o755)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ exec = \"{script}\" }}\n", cwd=sbin, path="./" + self.PROGRAM)
        self.login(d)

    def test_relative_config(self):
        """Start in etc with the relative configuration path service.cfg and a "working directory" that has no such
        file: the workers read the file that spawnd read."""
        top, work = self.scratch()
        start = os.path.join(top, "etc")
        os.mkdir(start)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=start,
                              relative_config=True, cfg=os.path.join(start, "service.cfg"))
        self.login(d)
        self.reload(d)

    def test_relative_config_include_confdir(self):
        """As test_relative_config, with the policy in part.cfg next to service.cfg, included as "$CONFDIR/part.cfg":
        the worker gets the absolute configuration path, so $CONFDIR names etc, not the working directory."""
        top, work = self.scratch()
        start = os.path.join(top, "etc")
        os.mkdir(start)
        with open(os.path.join(start, "part.cfg"), "w") as f:
            f.write(POLICY)
        d = self.start_daemon('include = "$$CONFDIR/part.cfg"\n', spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n",
                              cwd=start, relative_config=True, cfg=os.path.join(start, "service.cfg"))
        self.login(d)

    def test_exec_relative(self):
        """"exec" names a path relative to the start directory, with a "working directory": the workers run it."""
        top, work = self.scratch()
        self.copy_program(top, "sbin")
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ exec = \"sbin/{self.PROGRAM}\" working directory = \"{work}\" }}\n",
                              cwd=top)
        self.login(d)
        self.reload(d)
        if LINUX:
            self.assertEqual({os.readlink(f"/proc/{pid}/exe") for pid in d.workers()}, {os.path.join(top, "sbin", self.PROGRAM)})

    def test_other_program_in_working_directory(self):
        """A file with the name of the program in the "working directory" does not run."""
        _, work = self.scratch()
        marker = os.path.join(work, "ran")
        with open(os.path.join(work, self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
        os.chmod(os.path.join(work, self.PROGRAM), 0o755)
        sbin = os.path.dirname(binary(self.PROGRAM))
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=sbin,
                              path="./" + self.PROGRAM)
        self.login(d)
        self.assertFalse(os.path.exists(marker))

    def test_exec_other_file_in_working_directory(self):
        """"exec" names a path relative to the start directory, and the "working directory" has another file of the
        same relative name: the workers run the file that spawnd names, not the other file."""
        top, work = self.scratch()
        program = self.copy_program(top, "sbin")
        marker = os.path.join(top, "ran")
        os.mkdir(os.path.join(work, "sbin"))
        with open(os.path.join(work, "sbin", self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
        os.chmod(os.path.join(work, "sbin", self.PROGRAM), 0o755)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ exec = \"sbin/{self.PROGRAM}\" working directory = \"{work}\" }}\n",
                              cwd=top)
        self.login(d)
        self.assertFalse(os.path.exists(marker))
        if LINUX:
            self.assertEqual({os.readlink(f"/proc/{pid}/exe") for pid in d.workers()}, {program})

    def test_spawn_config_relative_to_working_directory(self):
        """"spawn { config = <relative> }" with a "working directory": the workers read that file in the working
        directory, as before."""
        top, work = self.scratch()
        with open(os.path.join(work, "worker.cfg"), "w") as f:
            f.write(config.render(template=self.TEMPLATE, body=POLICY, tmp=work))
        with open(os.path.join(top, "worker.cfg"), "w") as f:
            f.write(config.render(template=self.TEMPLATE, body=POLICY.replace("alicepw", "different"), tmp=top))
        # check=False: the worker reads worker.cfg, without the settings of the harness that keep its /proc entries readable
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ working directory = \"{work}\" config = worker.cfg }}\n", cwd=top)
        self.login(d)

    @unittest.skipUnless(LINUX, "reads the program files of the processes from /proc")
    def test_working_directory_start_directory_renamed(self):
        """Start as ./tac_plus-ng with a "working directory"; the start directory is renamed away, SIGHUP: spawnd
        stays on its program, and so do the workers."""
        top, work = self.scratch()
        old = self.copy_program(top, "sbin")
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n",
                              cwd=os.path.dirname(old), path="./" + self.PROGRAM)
        self.login(d)
        os.rename(os.path.join(top, "sbin"), os.path.join(top, "sbin.old"))
        old = os.path.join(top, "sbin.old", self.PROGRAM)
        self.reload(d)
        self.assertEqual(self.exe(d), (old, {old}))

    @unittest.skipUnless(LINUX, "finds the workers through /proc")
    def test_worker_before_sighup(self):
        """Start as ./tac_plus-ng with a "working directory"; a new start directory takes the place of the old one: a
        worker that starts before SIGHUP runs the program of spawnd, not the new one."""
        top, work = self.scratch()
        old = self.copy_program(top, "sbin")
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n",
                              cwd=os.path.dirname(old), path="./" + self.PROGRAM)
        self.login(d)
        os.rename(os.path.join(top, "sbin"), os.path.join(top, "sbin.old"))
        os.mkdir(os.path.join(top, "sbin"))
        marker = os.path.join(work, "marker")
        with open(os.path.join(top, "sbin", self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexec "{old.replace("/sbin/", "/sbin.old/")}" "$@"\n')
        os.chmod(os.path.join(top, "sbin", self.PROGRAM), 0o755)
        before = d.workers()
        self.assertTrue(before, d.descendants())
        for pid in before:
            os.kill(pid, signal.SIGTERM)
            d.baseline.forget(pid)
        wait_for(self, lambda: not set(d.workers()) & set(before), "the old worker is left")
        self.login(d)     # a new worker
        self.assertTrue(d.workers(), d.descendants())
        self.assertFalse(os.path.exists(marker))

    @unittest.skipUnless(LINUX, "getcwd() fails for a removed current directory (Linux)")
    def unknown_current_directory(self):
        """spawnd -v as ../tac_plus-ng with a "working directory", the current directory of spawnd removed, and a
        script of the same relative name next to the working directory: (the result, the file the script makes)."""
        top, _ = self.scratch()
        start, alt = os.path.join(top, "start"), os.path.join(top, "alt")
        os.makedirs(os.path.join(start, "empty"))
        os.makedirs(os.path.join(alt, "work"))
        marker = os.path.join(top, "marker")
        with open(os.path.join(alt, self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 42\n')
        os.chmod(os.path.join(alt, self.PROGRAM), 0o755)
        os.symlink(binary(self.PROGRAM), os.path.join(start, self.PROGRAM))
        cfg = os.path.join(top, "v.cfg")
        with open(cfg, "w") as f:
            f.write(f'id = spawnd {{ spawn {{ working directory = "{os.path.join(alt, "work")}" }} }}\nid = tac_plus-ng {{ }}\n')

        def enter():
            os.chdir("empty")
            os.rmdir(os.path.join(start, "empty"))
        p = subprocess.run(["../" + self.PROGRAM, "-v", cfg], executable=binary(self.PROGRAM), cwd=start, preexec_fn=enter,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=30, env=sanitizer_env())
        return p, marker

    def test_unknown_current_directory(self):
        """The worker of unknown_current_directory() does not run the script, and ends with EX_OSERR."""
        p, marker = self.unknown_current_directory()
        self.assertFalse(os.path.exists(marker), p)
        self.assertEqual(p.returncode, os.EX_OSERR, p)

    @needs_syslog
    def test_unknown_current_directory_line(self):
        """The same: the worker logs that spawnd has no current directory, so there is no absolute path."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        p, marker = self.unknown_current_directory()
        self.assertFalse(os.path.exists(marker), p)
        self.assertEqual(p.returncode, os.EX_OSERR, p)
        line = b"FATAL: spawnd can't get its current directory: no absolute path for ../" + self.PROGRAM.encode()
        wait_for(self, lambda: any(line in m for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))

    def test_relative_working_directory(self):
        """A relative "working directory", a relative program and configuration path: the workers start in that
        directory, also after SIGHUP."""
        top, _ = self.scratch()
        sbin = os.path.dirname(self.copy_program(top, "sbin"))
        os.mkdir(os.path.join(sbin, "run"))
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \"run\" }\n", cwd=sbin,
                              path="./" + self.PROGRAM, relative_config=True)
        self.login(d)
        self.reload(d)
        if LINUX:
            self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {os.path.join(sbin, "run")})

    def test_working_directory_dot(self):
        """"working directory = ." with a relative program and configuration path: the workers start, also after
        SIGHUP."""
        top, _ = self.scratch()
        sbin = os.path.dirname(self.copy_program(top, "sbin"))
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \".\" }\n", cwd=sbin,
                              path="./" + self.PROGRAM, relative_config=True)
        self.login(d)
        self.reload(d)

    def test_working_directory_script(self):
        """argv[0] ./tac_plus-ng is a script that runs real/tac_plus-ng next to its $0, with a "working directory":
        the workers start, also after SIGHUP."""
        top, work = self.scratch()
        start = os.path.dirname(self.copy_program(top, "start"))
        os.mkdir(os.path.join(start, "real"))
        os.rename(os.path.join(start, self.PROGRAM), os.path.join(start, "real", self.PROGRAM))
        with open(os.path.join(start, self.PROGRAM), "w") as f:
            f.write('#!/bin/sh\nexec "${0%/*}/real/' + self.PROGRAM + '" "$@"\n')
        os.chmod(os.path.join(start, self.PROGRAM), 0o755)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=start,
                              path="./" + self.PROGRAM, executable=os.path.join(".", "real", self.PROGRAM),
                              env={"LD_LIBRARY_PATH": os.path.join(prefix(), "lib")})
        self.login(d)
        self.reload(d)
        self.login(d)

    def test_working_directory_version(self):
        """-v with a configuration that sets a "working directory", started as ./tac_plus-ng: the worker gives the
        version."""
        top, work = self.scratch()
        sbin = os.path.dirname(self.copy_program(top, "sbin"))
        cfg = os.path.join(top, "v.cfg")
        with open(cfg, "w") as f:
            f.write(f'id = spawnd {{ spawn {{ working directory = "{work}" }} }}\nid = tac_plus-ng {{ }}\n')
        p = subprocess.run(["./" + self.PROGRAM, "-v", "../v.cfg"], cwd=sbin, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30, env=sanitizer_env())
        self.assertEqual(p.returncode, 0, p)
        self.assertIn(b"version", p.stderr + p.stdout, p)

    def test_unsearchable_ancestor_working_directory_missing(self):
        """The working directory does not exist: the worker stays in the start directory and starts from there."""
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \"absent\" }\n", path="./" + self.PROGRAM,
                              **self.unsearchable_start()[0])
        self.login(d)

    def test_config_other_file_in_working_directory(self):
        """A relative configuration path, and a file of the same relative name in the "working directory": the workers
        read the file that spawnd read."""
        top, work = self.scratch()
        start = os.path.join(top, "etc")
        os.mkdir(start)
        with open(os.path.join(work, "service.cfg"), "w") as f:
            f.write(config.render(template=self.TEMPLATE, body=POLICY.replace("alicepw", "otherpw"), tmp=work))
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=start,
                              relative_config=True, cfg=os.path.join(start, "service.cfg"))
        self.login(d)

    def test_exec_without_slash(self):
        """"exec = wrapper" (no slash) names a script in the start directory, with a "working directory": the workers
        run it, also after SIGHUP."""
        top, work = self.scratch()
        with open(os.path.join(top, "wrapper"), "w") as f:
            f.write('#!/bin/sh\nexec "%s" "$@"\n' % binary(self.PROGRAM))
        os.chmod(os.path.join(top, "wrapper"), 0o755)
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ exec = wrapper working directory = \"{work}\" }}\n",
                              cwd=top)
        self.login(d)
        d.reload()
        self.login(d)

    @unittest.skipUnless(LINUX, "reads the current directories of the processes from /proc")
    def test_absolute_paths_start_directory_replaced(self):
        """Absolute program and configuration paths; a new directory takes the place of the start directory: after
        SIGHUP, spawnd and the workers stay in the old directory."""
        top, _ = self.scratch()
        start = os.path.join(top, "start")
        os.mkdir(start)
        d = self.start_daemon(POLICY, cwd=start)
        self.login(d)
        os.rename(start, start + ".old")
        os.mkdir(start)
        self.reload(d)
        self.assertEqual(os.readlink(f"/proc/{d.pid}/cwd"), start + ".old")
        self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {start + ".old"})

    @unittest.skipUnless(LINUX, "finds the workers through /proc")
    def test_sibling_working_directory_start_directory_removed(self):
        """tac/{sbin,run,tmp}: start in tmp as ../sbin/tac_plus-ng, "working directory = ../run"; tmp is removed: a
        new worker starts with the relative path, which names the same file from run, also after SIGHUP."""
        top, _ = self.scratch()
        tac = os.path.join(top, "tac")
        os.mkdir(tac)
        self.copy_program(tac, "sbin")
        run, tmp = os.path.join(tac, "run"), os.path.join(tac, "tmp")
        os.mkdir(run)
        os.mkdir(tmp)
        d = self.start_daemon(POLICY, check=False, spawnd="\tspawn { working directory = \"../run\" }\n", cwd=tmp,
                              path="../sbin/" + self.PROGRAM)
        self.login(d)
        os.rmdir(tmp)
        before = d.workers()
        self.assertTrue(before, d.descendants())
        for pid in before:
            os.kill(pid, signal.SIGTERM)
        wait_for(self, lambda: not set(d.workers()) & set(before), "the old worker is left")
        self.login(d)     # a new worker
        self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {run})
        d.reload()
        self.login(d)

    @unittest.skipUnless(LINUX, "a lookup of .. in a removed current directory (Linux)")
    def test_version_unknown_current_directory_relative_config(self):
        """-v with a relative configuration path that sets a "working directory", the current directory of spawnd
        removed: the worker gives the version (it does not read the configuration)."""
        top, work = self.scratch()
        start = os.path.join(top, "start")
        os.makedirs(os.path.join(start, "empty"))
        with open(os.path.join(start, "v.cfg"), "w") as f:
            f.write(f'id = spawnd {{ spawn {{ working directory = "{work}" }} }}\nid = tac_plus-ng {{ }}\n')

        def enter():
            os.chdir("empty")
            os.rmdir(os.path.join(start, "empty"))
        p = subprocess.run([binary(self.PROGRAM), "-v", "../v.cfg"], cwd=start, preexec_fn=enter, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30, env=sanitizer_env())
        self.assertEqual(p.returncode, 0, p)
        self.assertIn(b"version", p.stderr + p.stdout, p)

    def test_absolute_paths_relative_pid_file(self):
        """Absolute program and configuration paths and a relative pid file; a new start directory, SIGHUP: the pid
        file stays in the old directory."""
        top, _ = self.scratch()
        start = os.path.join(top, "start")
        os.mkdir(start)
        d = self.start_daemon(POLICY, spawnd="\tpidfile = \"tac.pid\"\n", cwd=start)
        self.login(d)
        os.rename(start, start + ".old")
        os.mkdir(start)
        self.reload(d)
        self.assertEqual((os.path.exists(os.path.join(start, "tac.pid")), os.path.exists(os.path.join(start + ".old", "tac.pid"))),
                         (False, True))

    def test_start_directory_root(self):
        """spawnd starts in /, with relative program and configuration paths, and a "working directory" from which they
        name no file: the workers start, also after SIGHUP."""
        _, work = self.scratch()
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd="/",
                              path=binary(self.PROGRAM).lstrip("/"), relative_config=True)
        self.login(d)
        self.reload(d)

    @unittest.skipUnless(LINUX, "reads the program files of the processes from /proc")
    def test_working_directory_directory_link_switch(self):
        """The same as test_directory_link_switch, with a "working directory"."""
        top, work = self.scratch()
        programs = {name: self.copy_program(top, name) for name in ("v1", "v2")}
        os.symlink("v1", os.path.join(top, "live"))
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=top,
                              path=os.path.join("live", self.PROGRAM))
        self.login(d)
        self.assertEqual(self.exe(d), (programs["v1"], {programs["v1"]}))
        os.symlink("v2", os.path.join(top, "live.new"))
        os.replace(os.path.join(top, "live.new"), os.path.join(top, "live"))
        self.reload(d)
        self.assertEqual(self.exe(d), (programs["v2"], {programs["v2"]}))

    def caps_namespace(self, syslog=False):
        """Two sets of credentials with one uid: outside, run the test in a user namespace where spawnd keeps its
        capabilities (it can search a directory of mode 0600, as root) and give False; inside, give the environment
        for the daemon: tactest/dropcaps.c drops them at the id change of the worker, as setuid() from root does.
        syslog: also a mount namespace with /dev/log for Syslog."""
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not LINUX or not cc:
            self.skipTest("Linux and a C compiler")
        if "undefined" in sanitizers(self.PROGRAM):
            self.skipTest("the symbolizer cannot read the program there: the UBSan suppressions by function name fail")
        if os.getuid() == 0:
            self.skipTest('uid 0 (also in a user namespace that maps root): "userid = 0" means "not set"')
        if not os.environ.get(CAPS_NAMESPACE):
            unshare = ["unshare", "--user", "--map-current-user", "--keep-caps"] + (["--mount"] if syslog else [])
            env, fds = {CAPS_NAMESPACE: "1"}, ()
            if syslog:
                fd, path = syslog_socket(self)
                env, fds = {**env, SYSLOG: str(fd), CAPS_SYSLOG: path}, (fd,)
            run_in_namespace(self, self.id(), env, None, fds, unshare=unshare)
            return None
        if os.environ.get(CAPS_SYSLOG):
            bind_mount(self, os.environ[CAPS_SYSLOG], "/dev/log")
        shim = os.path.join(self.files_dir(), "dropcaps.so")
        subprocess.run([cc, "-shared", "-fPIC", "-o", shim, DROPCAPS_SOURCE], check=True, timeout=120,
                       stdin=subprocess.DEVNULL, capture_output=True)
        # an ASan build: the shim comes before libasan; sanitizer_env() adds the other options
        options = ":".join(filter(None, (os.environ.get("ASAN_OPTIONS"), "verify_asan_link_order=0")))
        patch = unittest.mock.patch.dict(os.environ, {"ASAN_OPTIONS": options})
        patch.start()
        self.addCleanup(patch.stop)
        return {"LD_PRELOAD": shim, "LD_LIBRARY_PATH": os.path.join(prefix(), "lib")}

    def private_start(self, inside=False):
        """tac/{sbin,run,priv}, priv with mode 0600 (as /root for the worker user). Returns (program, run, priv).
        inside: the program in priv/sbin, not in sbin."""
        top, _ = self.scratch()
        tac = os.path.join(top, "tac")
        os.mkdir(tac)
        run, priv = os.path.join(tac, "run"), os.path.join(tac, "priv")
        os.mkdir(run)
        os.mkdir(priv)
        program = self.copy_program(priv if inside else tac, "sbin")
        os.chmod(priv, 0o600)
        self.addCleanup(os.chmod, priv, 0o700)
        return program, run, priv

    def serve(self, d, program, wd):
        """Logins before and after SIGHUP; the workers run program in wd, without capabilities."""
        self.assertTrue(cap_eff(d.pid) & (1 << 2), "spawnd lacks CAP_DAC_READ_SEARCH")
        for reload in (False, True):
            if reload:
                d.reload()
            self.login(d)
            workers = d.workers()
            self.assertTrue(workers, d.descendants())
            self.assertEqual({cap_eff(pid) for pid in workers}, {0})
            self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in workers}, {wd})
            self.assertEqual({os.readlink(f"/proc/{pid}/exe") for pid in workers}, {program})

    def caps_daemon(self, env, wd, **kw):
        """spawnd with "userid" (the worker drops the capabilities), and wd as "working directory" if not None."""
        spawn = f"userid = {os.getuid()}" + (f' working directory = "{wd}"' if wd else "")
        return self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ {spawn} }}\n", env=env, **kw)

    def assert_worker_stops_spawnd(self, start, log=None, line=None):
        """start() starts spawnd; its first worker logs line (a regular expression) and exits with EX_CONFIG, so
        spawnd ends with it: no worker read the configuration."""
        try:
            d = start()
        except DaemonError as e:
            self.assertIn("exited with code 78 during startup", str(e))
        else:   # start_daemon() can see spawnd accept connections before the worker exits
            self.assertEqual(d.proc.wait(timeout=10), os.EX_CONFIG, d.stderr_tail())
        if log:
            wait_for(self, lambda: any(re.search(line, m) for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))

    def unreachable_line(self, use, path):
        # "userid" without "groupid": the worker keeps the group of spawnd
        return b"Can't %s %s as %d:%d: a directory on its path is not searchable: Permission denied" % (
            use, re.escape(path.encode()), os.getuid(), os.getegid())

    def test_caps_sibling(self):
        """spawnd can search its start directory tac/priv, the worker cannot. Start as ../sbin/tac_plus-ng,
        "working directory = <tac/run>": the relative path names the same file from tac/run, the worker starts."""
        env = self.caps_namespace()
        if env:
            program, run, priv = self.private_start()
            self.serve(self.caps_daemon(env, run, cwd=priv, path="../sbin/" + self.PROGRAM), program, run)

    def test_caps_sibling_relative_config(self):
        """The same with a relative configuration path that names the same file from tac/run."""
        env = self.caps_namespace()
        if env:
            program, run, priv = self.private_start()
            self.serve(self.caps_daemon(env, run, cwd=priv, path="../sbin/" + self.PROGRAM, relative_config=True), program, run)

    def test_caps_config_only(self):
        """An absolute program path and a relative configuration path that names the same file from the working
        directory, as "cd /root; /usr/sbin/tac_plus-ng ../etc/tac_plus-ng.cfg" with "working directory = /"."""
        env = self.caps_namespace()
        if env:
            _, run, priv = self.private_start()
            self.serve(self.caps_daemon(env, run, cwd=priv, relative_config=True), binary(self.PROGRAM), run)

    def test_caps_working_directory_root(self):
        """".." in the path with "working directory = /": as ../usr/sbin/tac_plus-ng from /root, with enough ".." to
        reach / from tac/priv."""
        env = self.caps_namespace()
        if env:
            program, _, priv = self.private_start()
            path = "../" * priv.count("/") + program.lstrip("/")
            self.serve(self.caps_daemon(env, "/", cwd=priv, path=path), program, "/")

    def test_caps_other_working_directory(self):
        """".." in the path with a working directory from which the relative path names no file: the worker gets the
        absolute path without tac/priv, which it cannot search."""
        env = self.caps_namespace()
        if env:
            program, run, priv = self.private_start()
            deep = os.path.join(run, "deep")
            os.mkdir(deep)
            self.serve(self.caps_daemon(env, deep, cwd=priv, path="../sbin/" + self.PROGRAM), program, deep)

    def test_caps_no_working_directory(self):
        """".." in the path without a working directory: start in tac/priv as ../sbin/tac_plus-ng (as
        ../usr/sbin/tac_plus-ng from /root). The worker stays in tac/priv, which it cannot search: it gets the absolute
        path without tac/priv."""
        env = self.caps_namespace()
        if env:
            program, _, priv = self.private_start()
            self.serve(self.caps_daemon(env, None, cwd=priv, path="../sbin/" + self.PROGRAM), program, priv)

    def test_caps_unsearchable_parent(self):
        """Start as ./tac_plus-ng in tac/priv/sbin, with "userid" and without a working directory. The worker cannot
        search tac/priv, but the relative path names the program from the start directory: the worker starts, also
        after SIGHUP."""
        env = self.caps_namespace()
        if env:
            program, _, _ = self.private_start(inside=True)
            start = os.path.dirname(program)
            self.serve(self.caps_daemon(env, None, cwd=start, path="./" + self.PROGRAM), program, start)

    def test_caps_unsearchable_parent_relative_config(self):
        """The same with a relative configuration path in tac/priv/sbin."""
        env = self.caps_namespace()
        if env:
            program, _, _ = self.private_start(inside=True)
            start = os.path.dirname(program)
            self.serve(self.caps_daemon(env, None, cwd=start, path="./" + self.PROGRAM, relative_config=True,
                                        cfg=os.path.join(start, "tac.cfg")), program, start)

    def test_caps_no_working_directory_relative_config(self):
        """As test_caps_no_working_directory, with a relative configuration path (as "cd /root; ../usr/sbin/tac_plus-ng ../etc/tac_plus-ng.cfg")."""
        env = self.caps_namespace()
        if env:
            program, _, priv = self.private_start()
            self.serve(self.caps_daemon(env, None, cwd=priv, path="../sbin/" + self.PROGRAM, relative_config=True), program, priv)

    def test_caps_no_working_directory_config_only(self):
        """An absolute program path and a relative configuration path, without a working directory (as
        "cd /root; /usr/sbin/tac_plus-ng ../etc/tac_plus-ng.cfg")."""
        env = self.caps_namespace()
        if env:
            _, _, priv = self.private_start()
            self.serve(self.caps_daemon(env, None, cwd=priv, relative_config=True), binary(self.PROGRAM), priv)

    def test_caps_no_working_directory_version(self):
        """-v from tac/priv as ../sbin/tac_plus-ng, with "userid" and without a working directory: the worker gives the
        version."""
        env = self.caps_namespace()
        if env:
            _, _, priv = self.private_start()
            cfg = os.path.join(self.files_dir(), "v.cfg")
            with open(cfg, "w") as f:
                f.write(f'id = spawnd {{ spawn {{ userid = {os.getuid()} }} }}\nid = tac_plus-ng {{ }}\n')
            p = subprocess.run(["../sbin/" + self.PROGRAM, "-v", cfg], cwd=priv, stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30, env={**sanitizer_env(), **env})
            self.assertEqual(p.returncode, 0, p)
            self.assertIn(b"version", p.stderr + p.stdout, p)

    def test_caps_folded_path(self):
        """"." and ".." in other forms: ./..//live/./tac_plus-ng from tac/priv, live a link to sbin,
        and a working directory from which the path names no file."""
        env = self.caps_namespace()
        if env:
            program, run, priv = self.private_start()
            os.symlink("sbin", os.path.join(os.path.dirname(run), "live"))
            deep = os.path.join(run, "deep")
            os.mkdir(deep)
            self.serve(self.caps_daemon(env, deep, cwd=priv, path="./..//live/./" + self.PROGRAM), program, deep)

    @needs_syslog
    def test_caps_unreachable_program(self):
        """A program that the worker cannot reach, with a working directory: start as ./tac_plus-ng in tac/priv/sbin. From tac/run the relative
        path names no file, and the absolute path needs search permission on tac/priv: the worker logs that and exits,
        and spawnd ends, as at a failed id change."""
        env = self.caps_namespace(syslog=True)
        if env:
            log = Syslog(self)
            program, run, _ = self.private_start(inside=True)
            self.assert_worker_stops_spawnd(
                lambda: self.caps_daemon(env, run, cwd=os.path.dirname(program), path="./" + self.PROGRAM), log,
                self.unreachable_line(b"run", program))

    @needs_syslog
    def test_caps_unreachable_config(self):
        """The same for a relative configuration path: the configuration file is in tac/priv/etc."""
        env = self.caps_namespace(syslog=True)
        if env:
            log = Syslog(self)
            _, run, priv = self.private_start()
            etc = os.path.join(priv, "etc")
            os.mkdir(etc)
            cfg = os.path.join(etc, "tac.cfg")
            self.assert_worker_stops_spawnd(lambda: self.caps_daemon(env, run, cwd=etc, relative_config=True, cfg=cfg), log,
                                            self.unreachable_line(b"read", cfg))

    @needs_syslog
    def test_caps_unreachable_program_later_worker(self):
        """As test_caps_unreachable_program for a later worker: at first tac/run has a link to the program. Without it,
        a new worker logs the error and exits; spawnd keeps serving, and starts a new worker at the next connection,
        not at once. The connection can get a second worker: spawnd tries again when the hand-over to the first one
        fails because it exited."""
        env = self.caps_namespace(syslog=True)
        if not env:
            return
        log = Syslog(self)
        program, run, _ = self.private_start(inside=True)
        link = os.path.join(run, self.PROGRAM)
        os.link(program, link)
        d = self.caps_daemon(env, run, cwd=os.path.dirname(program), path="./" + self.PROGRAM)
        self.login(d)
        # SCM_DONE comes after SCM_MAX: a worker read the configuration
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")
        os.unlink(link)
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_for(self, lambda: not set(d.workers()) & set(old), "the old worker is left")
        line = self.unreachable_line(b"run", program)

        def failures():
            return sum(1 for m in log.messages if re.search(line, m))

        self.assertFalse(self.logs_in(d))
        wait_for(self, lambda: failures() >= 1, lambda: "no log line %r: %r" % (line, log.messages))
        select.select([], [], [], 0.5)
        n = failures()
        self.assertLessEqual(n, 2, log.messages)
        select.select([], [], [], 2.0)
        self.assertEqual(failures(), n, log.messages)
        self.assertIsNone(d.proc.poll(), d.stderr_tail())
        os.link(program, link)
        wait_for(self, lambda: self.logs_in(d), "no login after the link came back")

    @needs_syslog
    @unittest.skipUnless(LINUX, "a bind mount in a user and mount namespace")
    def test_mount_over_start_directory_later_worker(self):
        """Start as ./tac_plus-ng with a "working directory"; then a directory with another file of that name is mounted
        over the start directory. A new worker does not run that file: the absolute path names another file than the
        one of spawnd. The worker logs that and exits, and spawnd keeps serving."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        top, work = self.scratch()
        program = self.copy_program(top, "sbin")
        other = os.path.join(top, "other")
        os.mkdir(other)
        marker = os.path.join(top, "ran")
        with open(os.path.join(other, self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
        os.chmod(os.path.join(other, self.PROGRAM), 0o755)
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n",
                              cwd=os.path.dirname(program), path="./" + self.PROGRAM)
        self.login(d)
        # SCM_DONE comes after SCM_MAX: a worker read the configuration
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")
        bind_mount(self, other, os.path.dirname(program))
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_for(self, lambda: not set(d.workers()) & set(old), "the old worker is left")
        line = b"Can't run %s as %d:%d: the path names another file now" % (re.escape(program.encode()), os.geteuid(),
                                                                              os.getegid())
        self.assertFalse(self.logs_in(d))
        wait_for(self, lambda: any(re.search(line, m) for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))
        self.assertIsNone(d.proc.poll(), d.stderr_tail())
        self.assertFalse(os.path.exists(marker))

    @needs_syslog
    def test_caps_mount_over_unsearchable_start_directory(self):
        """Start as ./tac_plus-ng in priv, with "userid" and without a working directory. Then priv gets mode 0600 (the
        worker cannot search it), and a directory with another file of that name is mounted over it. A new worker
        does not run that file: the first stat() runs with the ids of spawnd, before the id change, so the worker
        knows the file of spawnd and sees that the absolute path names another file now."""
        env = self.caps_namespace(syslog=True)
        if not env:
            return
        log = Syslog(self)
        top, _ = self.scratch()
        priv, other = os.path.join(top, "priv"), os.path.join(top, "other")
        os.mkdir(priv)
        os.mkdir(other)
        program = os.path.join(priv, self.PROGRAM)
        shutil.copy2(binary(self.PROGRAM), program)
        marker = os.path.join(top, "ran")
        with open(os.path.join(other, self.PROGRAM), "w") as f:
            f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
        os.chmod(os.path.join(other, self.PROGRAM), 0o755)
        d = self.caps_daemon(env, None, cwd=priv, path="./" + self.PROGRAM)
        self.login(d)
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")
        os.chmod(priv, 0o600)
        self.addCleanup(os.chmod, priv, 0o700)
        bind_mount(self, other, priv)
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_for(self, lambda: not set(d.workers()) & set(old), "the old worker is left")
        line = b"Can't run %s as %d:%d: the path names another file now" % (re.escape(program.encode()), os.geteuid(),
                                                                              os.getegid())
        self.assertFalse(self.logs_in(d))
        wait_for(self, lambda: any(re.search(line, m) for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))
        self.assertIsNone(d.proc.poll(), d.stderr_tail())
        self.assertFalse(os.path.exists(marker))

    @needs_syslog
    def test_exec_without_slash_removed_later_worker(self):
        """"exec = wrapper" (no slash) with a "working directory"; the script is removed: a new worker logs that the file
        is not there, and the hint to use an absolute path. spawnd keeps serving."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        top, work = self.scratch()
        wrapper = os.path.join(top, "wrapper")
        with open(wrapper, "w") as f:
            f.write('#!/bin/sh\nexec "%s" "$@"\n' % binary(self.PROGRAM))
        os.chmod(wrapper, 0o755)
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ exec = wrapper working directory = \"{work}\" }}\n",
                              cwd=top)
        self.login(d)
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")
        os.rename(wrapper, wrapper + ".away")
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_for(self, lambda: not set(d.workers()) & set(old), "the old worker is left")
        self.assertFalse(self.logs_in(d))
        for line in (b"Can't run %s as %d:%d: the file is not there: No such file or directory" % (
                         re.escape(wrapper.encode()), os.geteuid(), os.getegid()),
                     b"Try calling wrapper with its absolute path"):
            wait_for(self, lambda: any(re.search(line, m) for m in log.messages),
                     lambda: "no log line %r: %r" % (line, log.messages))
        self.assertIsNone(d.proc.poll(), d.stderr_tail())

    def test_configuration_url(self):
        """The configuration as a file:// URL, with a "working directory": the URL is not a relative path, the workers
        get it as given. The directory of the file has characters that the URL must encode."""
        if "curl" not in features(self.PROGRAM):
            self.skipTest("a build without curl")
        top, work = self.scratch()
        etc = os.path.join(top, "e tc#%41?")
        os.mkdir(etc)
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", config_url=True,
                              cfg=os.path.join(etc, "service.cfg"))
        self.login(d)

    @needs_syslog
    def test_caps_unreachable_program_other_file(self):
        """As test_caps_unreachable_program, with another file of the same relative name in tac/run: the worker does
        not run it. It logs the error and exits, and spawnd ends."""
        env = self.caps_namespace(syslog=True)
        if env:
            log = Syslog(self)
            program, run, _ = self.private_start(inside=True)
            marker = os.path.join(run, "ran")
            with open(os.path.join(run, self.PROGRAM), "w") as f:
                f.write(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
            os.chmod(os.path.join(run, self.PROGRAM), 0o755)
            self.assert_worker_stops_spawnd(
                lambda: self.caps_daemon(env, run, cwd=os.path.dirname(program), path="./" + self.PROGRAM), log,
                self.unreachable_line(b"run", program))
            self.assertFalse(os.path.exists(marker))

    @needs_syslog
    def test_caps_unreachable_program_after_sighup(self):
        """As test_caps_unreachable_program for the first worker after SIGHUP: at first tac/run has a link to the
        program. Without it, SIGHUP: the first worker of the new image logs the error and exits, and spawnd ends, as at
        a configuration error after SIGHUP."""
        env = self.caps_namespace(syslog=True)
        if not env:
            return
        log = Syslog(self)
        program, run, _ = self.private_start(inside=True)
        link = os.path.join(run, self.PROGRAM)
        os.link(program, link)
        d = self.caps_daemon(env, run, cwd=os.path.dirname(program), path="./" + self.PROGRAM)
        self.login(d)
        os.unlink(link)
        os.kill(d.pid, signal.SIGHUP)
        self.assertEqual(d.proc.wait(timeout=30), os.EX_CONFIG, d.stderr_tail())
        line = self.unreachable_line(b"run", program)
        wait_for(self, lambda: any(re.search(line, m) for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))

    def test_caps_unreachable_version(self):
        """-v as ./tac_plus-ng from tac/priv/sbin, with "userid" and a working directory from which the path names no
        file: the absolute path needs search permission on tac/priv, so the worker exits with EX_CONFIG."""
        env = self.caps_namespace()
        if env:
            program, run, _ = self.private_start(inside=True)
            cfg = os.path.join(self.files_dir(), "v.cfg")
            with open(cfg, "w") as f:
                f.write(f'id = spawnd {{ spawn {{ userid = {os.getuid()} working directory = "{run}" }} }}\n'
                        'id = tac_plus-ng { }\n')
            p = subprocess.run(["./" + self.PROGRAM, "-v", cfg], cwd=os.path.dirname(program), stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30, env={**sanitizer_env(), **env})
            self.assertEqual(p.returncode, os.EX_CONFIG, p)

    @needs_syslog
    def test_caps_not_a_directory(self):
        """argv[0] ./x/tac_plus-ng, x a file, without "userid": stat() of the absolute path fails with ENOTDIR. The
        worker logs the error with the user and group ids that it has, and exits with EX_CONFIG; spawnd ends."""
        env = self.caps_namespace(syslog=True)
        if not env:
            return
        log = Syslog(self)
        top, _ = self.scratch()
        start = os.path.join(top, "start")
        os.mkdir(start)
        open(os.path.join(start, "x"), "w").close()
        path = os.path.join(start, "x", self.PROGRAM)
        line = b"Can't run %s as %d:%d: Not a directory" % (re.escape(path.encode()), os.geteuid(), os.getegid())
        self.assert_worker_stops_spawnd(
            lambda: self.start_daemon(POLICY, check=False, cwd=start, path=os.path.join(".", "x", self.PROGRAM),
                                      executable=binary(self.PROGRAM), env=env), log, line)

    @needs_syslog
    def test_program_renamed_away_later_worker(self):
        """Start as ./tac_plus-ng, without "userid" and without a working directory. The program is renamed away:
        a new worker logs that the file is not there and exits; spawnd keeps serving. After the program comes back, a
        login works. This test also runs under the sanitizers."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        top, _ = self.scratch()
        program = self.copy_program(top, "sbin")
        d = self.start_daemon(POLICY, check=False, cwd=os.path.dirname(program), path="./" + self.PROGRAM)
        self.login(d)
        # SCM_DONE comes after SCM_MAX: a worker read the configuration
        wait_for(self, lambda: connections(d.pid) == 0, "spawnd did not read SCM_DONE")
        os.rename(program, program + ".away")
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        wait_for(self, lambda: not set(d.workers()) & set(old), "the old worker is left")
        line = b"Can't run %s as %d:%d: the file is not there: No such file or directory" % (
            re.escape(program.encode()), os.geteuid(), os.getegid())

        self.assertFalse(self.logs_in(d))
        wait_for(self, lambda: any(re.search(line, m) for m in log.messages), lambda: "no log line %r: %r" % (line, log.messages))
        self.assertIsNone(d.proc.poll(), d.stderr_tail())
        os.rename(program + ".away", program)
        wait_for(self, lambda: self.logs_in(d), "no login after the program came back")

    def skip_without_fuse(self):
        """Skip where tactest/fuse_stall.py cannot mount its file system in the namespace of run_in_namespace()."""
        if not os.path.exists("/dev/fuse"):
            self.skipTest("no /dev/fuse")
        skip_without_namespace(self)
        mp = tempfile.mkdtemp(prefix="tactest-fuse-")
        self.addCleanup(os.rmdir, mp)
        with subprocess.Popen(UNSHARE + [sys.executable, FUSE_STALL, mp, os.devnull, str(os.getpid())], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            ready = select.select([p.stdout], [], [], 30)[0] and p.stdout.readline().strip() == b"ready"
            p.kill()
            err = p.communicate()[1].decode("utf-8", "replace").strip()
        if not ready:
            self.skipTest("no FUSE mount in a user and mount namespace: %s" % (err.splitlines() or ["no answer in 30 s"])[-1])

    def stalled_start(self):
        """In a mount namespace: top/start is a FUSE file system that holds each request while stall(True) is in
        effect. Returns (top, work, start, stall). The caller runs skip_without_fuse() before the namespace: a skip in it fails."""
        top, work = self.scratch()
        start = os.path.join(top, "start")
        os.mkdir(start)
        flag = os.path.join(top, "stall")
        srv = subprocess.Popen([sys.executable, FUSE_STALL, start, flag, str(os.getpid())], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
        self.addCleanup(srv.wait)
        self.addCleanup(srv.kill)
        self.assertEqual(srv.stdout.readline().strip(), b"ready")
        libc = ctypes.CDLL(None, use_errno=True)
        self.addCleanup(libc.umount2, start.encode(), 2)

        def stall(on):
            with open(flag, "w") as f:
                f.write("1" if on else "0")
        self.addCleanup(stall, False)
        return top, work, start, stall

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "a mount namespace (unshare)")
    def test_fuse_probe_unusable_device(self):
        """A /dev/fuse that cannot mount (here /dev/null): skip_without_fuse() skips before the namespace of the test."""
        if not os.environ.get(FUSE_UNUSABLE):
            if not os.path.exists("/dev/fuse"):
                self.skipTest("no /dev/fuse to mount on")
            run_in_namespace(self, self.id(), {FUSE_UNUSABLE: "1"}, ("/dev/null", "/dev/fuse"))
            return
        with self.assertRaisesRegex(unittest.SkipTest, r"^no FUSE mount in a user and mount namespace: OSError: \[Errno 22\] mount$"):
            self.skip_without_fuse()

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "a mount namespace (unshare)")
    def test_absolute_paths_stalled_start_directory(self):
        """Absolute program and configuration paths; the file system of the start directory does not answer: SIGHUP
        gives a new image."""
        if not os.environ.get(MOUNT_NAMESPACE):
            self.skip_without_fuse()
            run_in_namespace(self, self.id(), {MOUNT_NAMESPACE: "1"}, None)
            return
        _, _, start, stall = self.stalled_start()
        d = self.start_daemon(POLICY, check=False, cwd=start)
        self.login(d)
        stall(True)
        d.reload(timeout=25.0)

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "a mount namespace (unshare)")
    def test_absolute_paths_stalled_start_directory_worker(self):
        """Absolute program and configuration paths, a "working directory" on another file system; the file system of
        the start directory does not answer: a new worker starts."""
        if not os.environ.get(MOUNT_NAMESPACE):
            self.skip_without_fuse()
            run_in_namespace(self, self.id(), {MOUNT_NAMESPACE: "1"}, None)
            return
        _, work, start, stall = self.stalled_start()
        d = self.start_daemon(POLICY, check=False, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", cwd=start)
        self.login(d)
        before = d.workers()
        self.assertTrue(before, d.descendants())
        stall(True)
        for pid in before:
            os.kill(pid, signal.SIGTERM)
        wait_for(self, lambda: not set(d.workers()) & set(before), "the old worker is left")

        wait_for(self, lambda: self.logs_in(d), "no login: the new worker did not start", timeout=20)

    def unsearchable_start(self, setup=None, inner=""):
        """A copy of the program in private/<inner>/start, private with mode 0600: (the keyword arguments for the
        daemon, the path of the copy). setup(start) runs before the mode change.

        The absolute path needs search permission on private, the path relative to start does not. The keyword
        arguments: a preexec_fn that changes to start, and LD_LIBRARY_PATH for the libraries of the prefix, which
        $ORIGIN/../lib does not reach.
        """
        if not LINUX:
            self.skipTest("getcwd() gives the path without search permission on the ancestors (Linux)")
        with open("/proc/self/status") as f:
            caps = int(next(line for line in f if line.startswith("CapEff:")).split()[1], 16)
        if caps & (1 << 1 | 1 << 2):
            self.skipTest("CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH: the search permission does not apply")
        if "undefined" in sanitizers(self.PROGRAM):
            self.skipTest("the symbolizer cannot read the program there: the UBSan suppressions by function name fail")
        top, _ = self.scratch()
        private = os.path.join(top, "private")
        os.makedirs(os.path.join(private, inner))
        program = self.copy_program(os.path.join(private, inner), "start")
        if setup:
            setup(os.path.dirname(program))
        start = os.open(os.path.dirname(program), os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, start)
        os.chmod(private, 0o600)
        self.addCleanup(os.chmod, private, 0o700)
        env = {"LD_LIBRARY_PATH": os.path.join(prefix(), "lib")}
        return {"preexec_fn": lambda: os.fchdir(start), "env": env}, program

    def test_unsearchable_ancestor(self):
        """Start as ./tac_plus-ng in a directory whose parent the user cannot search: the workers start, also after
        SIGHUP."""
        d = self.start_daemon(POLICY, path="./" + self.PROGRAM, **self.unsearchable_start()[0])
        self.login(d)
        self.reload(d)

    def test_unsearchable_ancestor_other_working_directory(self):
        """Start as ./tac_plus-ng with a "working directory" from which the relative path names no file: the absolute
        path needs search permission on the parent, so the worker exits with EX_CONFIG, and spawnd ends with it."""
        kw, _ = self.unsearchable_start()
        work = os.path.join(os.path.realpath(self.files_dir()), "work")
        self.assert_worker_stops_spawnd(lambda: self.start_daemon(
            POLICY, check=False, spawnd=f"\tspawn {{ working directory = \"{work}\" }}\n", path="./" + self.PROGRAM, **kw))

    def test_unsearchable_ancestor_working_directory(self):
        """As test_unsearchable_ancestor, with "working directory = .": the worker changes to the start directory again."""
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \".\" }\n", path="./" + self.PROGRAM,
                              **self.unsearchable_start()[0])
        self.login(d)

    def test_unsearchable_ancestor_working_directory_start(self):
        """The same with the absolute path of the start directory as "working directory": the chdir() fails, the worker
        stays in the start directory and starts from there."""
        kw, program = self.unsearchable_start()
        d = self.start_daemon(POLICY, spawnd=f"\tspawn {{ working directory = \"{os.path.dirname(program)}\" }}\n",
                              path="./" + self.PROGRAM, **kw)
        self.login(d)
        self.reload(d)

    def test_unsearchable_ancestor_working_directory_link(self):
        """The same with a "working directory" that is a link to the start directory: the worker starts there."""
        kw, _ = self.unsearchable_start(lambda start: os.symlink(".", os.path.join(start, "self")))
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \"self\" }\n", path="./" + self.PROGRAM, **kw)
        self.login(d)
        self.reload(d)

    def test_unsearchable_ancestor_sibling_working_directory(self):
        """private/tac/{start,run}: start as ../start/tac_plus-ng, "working directory = ../run": the relative path
        names the same file from run, and the worker starts with it, also after SIGHUP."""
        kw, program = self.unsearchable_start(lambda start: os.mkdir(os.path.join(os.path.dirname(start), "run")), "tac")
        run = os.path.join(os.path.dirname(os.path.dirname(program)), "run")
        d = self.start_daemon(POLICY, spawnd="\tspawn { working directory = \"../run\" }\n", path="../start/" + self.PROGRAM,
                              **kw)
        self.login(d)
        self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {run})
        self.reload(d)
        self.assertEqual({os.readlink(f"/proc/{pid}/cwd") for pid in d.workers()}, {run})

    def test_unsearchable_ancestor_parse_only(self):
        """As test_unsearchable_ancestor, with -P: the parser starts."""
        kw, _ = self.unsearchable_start()
        cfg = self.scratch_file("parse.cfg", config.render(template=self.TEMPLATE, body=POLICY))
        code, out = parse_only(cfg, program_path="./" + self.PROGRAM, **kw)
        self.assertEqual(code, 0, out)


class DoneMessagesWaitForSpawnd:
    """A worker tells spawnd with SCM_DONE that a user is gone, and with SCM_DYING that it retires.

    When the socket to spawnd was full, the message was lost. The socket of the worker does not block.
    spawnd then counted users that were gone, and used them to choose a worker and for "users max".
    Here USERS connections end while spawnd is stopped.
    Mixed into a DaemonTestCase, also for tac_plus in test_tac_plus.py.
    """

    USERS = 1000
    RETIRE = 10  # "retire timeout": it ends while spawnd is stopped

    def wait_count(self, d, pid, want, timeout):
        deadline = time.monotonic() + timeout
        while d.users(pid) != want and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        return d.users(pid)

    def fill_socket_to_spawnd(self, body, **kw):
        """Stop spawnd and end USERS of USERS + 1 connections: their SCM_DONE messages fill the socket."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        # the worker raises its limit to hard and takes hard / 4 users (SCM_MAX)
        if hard != resource.RLIM_INFINITY and hard < 4 * (self.USERS + 1):
            self.skipTest("the hard descriptor limit is below %d" % (4 * (self.USERS + 1)))
        if soft < self.USERS + 100:
            resource.setrlimit(resource.RLIMIT_NOFILE, (self.USERS + 100, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        # a datagram that waits in the socket uses about 768 bytes of the send buffer of the worker
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            if a.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) >= 512 * self.USERS:
                self.skipTest("the socket to spawnd holds all %d messages" % self.USERS)
        d = self.start_daemon(body, spawnd="\tspawn { users max = %d }\n" % (2 * self.USERS), **kw)
        (worker,) = d.workers()
        # the soft limit of the worker: the select backend (IO_POLL_MECHANISM=16) sets it to FD_SETSIZE
        limit = resource.prlimit(worker, resource.RLIMIT_NOFILE)[0]
        if limit != resource.RLIM_INFINITY and limit < 4 * (self.USERS + 1):
            self.skipTest("the descriptor limit of the worker is %d, below %d" % (limit, 4 * (self.USERS + 1)))
        conns = []
        for _ in range(self.USERS + 1):
            conns.append(socket.create_connection(d.addr))
            self.addCleanup(conns[-1].close)
        self.assertEqual(self.wait_count(d, worker, self.USERS + 1, 10.0), self.USERS + 1)
        sigstop(d.pid)
        self.addCleanup(os.kill, d.pid, signal.SIGCONT)
        for c in conns[1:]:  # conns[0] stays: a count sent twice would show
            c.close()
        self.assertEqual(self.wait_count(d, worker, 1, 10.0), 1)
        return d, worker, conns[0]

    def test_done_messages_wait_for_spawnd(self):
        d, worker, _ = self.fill_socket_to_spawnd(self.CONFIG)
        # spawnd is stopped and messages wait: the worker must not try again without a pause
        cpu = cpu_seconds(worker)
        select.select([], [], [], 2.0)
        self.assertLess(cpu_seconds(worker) - cpu, 0.5, "the worker used the CPU while spawnd was stopped")
        os.kill(d.pid, signal.SIGCONT)
        self.assertEqual(self.wait_count(d, d.pid, 1, 5.0), 1, "spawnd still counts users that are gone")
        select.select([], [], [], 2.5)  # more than two retries
        self.assertEqual(d.users(d.pid), 1, "the worker sent the count again")
        self.assertEqual(list(d.workers()), [worker], "the worker was replaced")

    def retired(self, pid):
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return b"dying when idle" in f.read()

    def retire_while_spawnd_stopped(self, body="", **kw):
        """The retire timeout ends while SCM_DONE messages fill the socket: SCM_DYING has to wait."""
        start = time.monotonic()
        d, worker, conn = self.fill_socket_to_spawnd(body + self.CONFIG + "\tretire timeout = %d\n" % self.RETIRE, **kw)
        if time.monotonic() - start >= self.RETIRE - 1:
            self.skipTest("the socket was not full before the retire timeout")
        d.baseline.forget(worker)
        deadline = time.monotonic() + self.RETIRE + 10
        while not self.retired(worker):
            self.assertLess(time.monotonic(), deadline, "the worker did not retire")
            select.select([], [], [], 0.05)
        return d, worker, conn

    def wait_exit(self, pid, timeout):
        deadline = time.monotonic() + timeout
        while alive(pid) and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        return alive(pid)

    def test_dying_message_waits_for_spawnd(self):
        d, worker, conn = self.retire_while_spawnd_stopped()
        os.kill(d.pid, signal.SIGCONT)
        # spawnd drops a worker and its users at SCM_DYING
        self.assertEqual(self.wait_count(d, d.pid, 0, 5.0), 0, "spawnd still counts the users of the retired worker")
        conn.close()
        self.assertFalse(self.wait_exit(worker, 5.0), "the retired worker did not exit when idle")

    def test_retired_worker_exits_while_spawnd_stopped(self):
        _, worker, conn = self.retire_while_spawnd_stopped()
        conn.close()
        self.assertFalse(self.wait_exit(worker, 5.0), "a waiting SCM_DYING kept the idle worker alive")

    @needs_unix_diag
    def test_connection_passed_before_scm_dying_is_served(self):
        # the last user ends while a connection that spawnd passed before it read SCM_DYING is still unread
        missing = sock_diag_missing(socket.IPPROTO_TCP)
        if missing:
            self.skipTest(missing)
        d, worker, conn = self.retire_while_spawnd_stopped()
        sigstop(worker)
        self.addCleanup(resume, worker)
        scm, before = spawnd_socket(d.pid, worker)  # by inode: spawnd closes its end at SCM_DYING of the worker
        conn.close()
        os.kill(d.pid, signal.SIGCONT)
        late = socket.create_connection(d.addr)
        self.addCleanup(late.close)
        # the stopped worker reads nothing: the connection of spawnd waits in its socket
        wait_for(self, lambda: unix_socket(scm)[1] > before, "spawnd did not pass the connection")
        os.kill(worker, signal.SIGCONT)
        late.settimeout(3.0)
        late.sendall(b"x")  # a part of a header: a worker that has the connection waits for the rest
        try:
            self.assertNotEqual(late.recv(1), b"", "the connection was closed")
        except ConnectionResetError:
            self.fail("the connection was reset")
        except TimeoutError:
            pass
        # the worker has the connection among its fds and read the message (MSG_PEEK shows the fd before that)
        found, _ = _sock_diag_dump(d.address, d.port, socket.IPPROTO_TCP)
        (inode,) = [inode for remote, _, inode in found if remote == late.getsockname()]

        def read():
            queue = unix_socket(scm)  # None: the worker closed its end
            return inode in daemon_socket_inodes(worker) and (queue is None or queue[1] <= before)

        wait_for(self, read, "the worker did not read the connection")
        late.settimeout(0.5)
        with self.assertRaises(TimeoutError, msg="the worker closed the connection"):
            late.recv(1)

    def test_sighup_tells_spawnd(self):
        # at SIGHUP the worker sends SCM_DYING, also when it has to wait, so that spawnd drops it and its users
        d, worker, conn = self.fill_socket_to_spawnd(self.CONFIG)
        d.baseline.forget(worker)
        os.kill(worker, signal.SIGHUP)
        deadline = time.monotonic() + 10
        while not self.retired(worker):
            self.assertLess(time.monotonic(), deadline, "the worker did not see SIGHUP")
            select.select([], [], [], 0.05)
        os.kill(d.pid, signal.SIGCONT)
        self.assertEqual(self.wait_count(d, d.pid, 0, 5.0), 0, "spawnd still counts the users of the worker after SIGHUP")
        conn.close()
        self.assertFalse(self.wait_exit(worker, 5.0), "the worker did not exit when idle after SIGHUP")


@unittest.skipUnless(LINUX, "processes are found through /proc")
class DoneMessages(DoneMessagesWaitForSpawnd, DaemonTestCase):
    CONFIG = POLICY

    @needs_unix_diag
    def test_retired_worker_exits_after_a_dropped_datagram(self):
        # the last user ends while a datagram that the worker drops waits: no RADIUS dictionary here.
        # "cleanup interval": the retire tick is at 15 s, the next one is later than the end of the test.
        d, worker, conn = self.retire_while_spawnd_stopped("\tcleanup interval = 15\n", udp=True)
        # the next tick also ends an idle retired worker: 15 s after the retire tick, 30 s after the start or later
        while True:  # CLOCK_BOOTTIME (starttime) less monotonic: from reads with no pause between them
            first = time.monotonic()
            boot, now = time.clock_gettime(time.CLOCK_BOOTTIME), time.monotonic()
            if now - first < 0.01:
                break
        next_tick = now + proc_stat(worker)[2] / os.sysconf("SC_CLK_TCK") - boot + 2 * 15 - 0.5
        sigstop(worker)
        self.addCleanup(resume, worker)
        conn.close()
        os.kill(d.pid, signal.SIGCONT)
        before = spawnd_queue(d.pid, worker)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"\x01\x01\x00\x14" + bytes(16), d.udp_addr)
            left = next_tick - 4 - time.monotonic()
            if left < 1:
                self.skipTest("the retire tick came late: no time for the datagram before the next cleanup tick")
            wait_for(self, lambda: spawnd_queue(d.pid, worker) > before, "spawnd did not pass the datagram", left)
        os.kill(worker, signal.SIGCONT)
        wait_for(self, lambda: not alive(worker), "the retired worker did not exit after the dropped datagram",
                 next_tick - time.monotonic())
        self.assertLess(time.monotonic(), next_tick, "the exit came after the time of the next cleanup tick")


class RetiringWorkerTests:
    """A worker at its "retire limit" sends SCM_DYING. spawnd then drops the worker and its users.

    Mixed into a DaemonTestCase, also for tac_plus in test_tac_plus.py.
    """

    def login(self, d):
        """A connection that logs in, or None when spawnd does not take it."""
        try:
            c = self.connect(daemon=d, timeout=3.0)
            if c.pap("alice", "alicepw").status_name == "PASS":
                return c
        except (OSError, Closed, ProtocolError):
            pass
        return None

    def wait_count(self, d, want, timeout=5.0):
        deadline = time.monotonic() + timeout
        while d.users() != want and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        return d.users()

    def test_connections_after_scm_dying(self):
        # "retire limit = 2": the second user of a worker fills "users max" and makes it send SCM_DYING
        d = self.start_daemon("\tretire limit = 2\n" + self.CONFIG,
                              spawnd="\tspawn { instances min = 1 instances max = 1 users min = 1 users max = 2 }\n")
        held = [self.login(d), self.login(d)]
        self.assertNotIn(None, held)
        (old,) = d.workers()
        d.baseline.forget(old)
        self.assertEqual(self.wait_count(d, 0), 0, "spawnd still counts the users of the retiring worker")
        new = self.login(d)
        self.assertIsNotNone(new, "spawnd took no connection after SCM_DYING freed the user limit")
        self.assertEqual(sorted(d.workers()), sorted([old] + [p for p in d.workers() if p != old]))
        self.assertEqual(len(d.workers()), 2, "the new connection did not go to a new worker")
        self.assertEqual(d.users(), 1)
        for c in held:
            c.close()
        deadline = time.monotonic() + 5
        while alive(old) and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertFalse(alive(old), "the retired worker did not exit when idle")
        self.assertEqual(d.users(), 1, "the users of the retired worker were taken off twice")
        new.close()
        self.assertEqual(self.wait_count(d, 0), 0)

    def test_retired_worker_exits_when_idle(self):
        # a long "cleanup interval": no keepalive finds the closed socket to spawnd during the test
        d = self.start_daemon("\tcleanup interval = 60\n\tretire limit = 1\n" + self.CONFIG)
        c = self.login(d)
        self.assertIsNotNone(c)
        (old,) = d.workers()
        d.baseline.forget(old)
        self.assertEqual(self.wait_count(d, 0), 0)
        c.close()
        deadline = time.monotonic() + 5
        while alive(old) and time.monotonic() < deadline:
            select.select([], [], [], 0.05)
        self.assertFalse(alive(old), "the retired worker did not exit when its last user ended")


@unittest.skipUnless(LINUX, "processes are found through /proc")
class RetiringWorker(RetiringWorkerTests, DaemonTestCase):
    CONFIG = POLICY


@unittest.skipUnless(LINUX, "listeners are found through /proc")
class OverloadReset(DaemonTestCase):
    """"overload = reset" closes the listeners at "users max" and binds them again when a user leaves.

    spawnd counted a failed bind again at each re-bind, and exited when the
    count reached the number of listeners. A listener whose port was in use
    stopped spawnd at the first re-bind, although the other listener worked.
    """

    CONFIG = None
    SPAWND = "\toverload = reset\n\tspawn { users max = 1 }\n"
    CYCLES = 3

    def wait_listening(self, d, listening, port=None):
        deadline = time.monotonic() + 5
        while ((port or d.port, TCP_LISTEN) in tcp_fds(d.pid)) != listening:
            self.assertIsNone(d.proc.poll(), "spawnd exited with code %s" % d.proc.returncode)
            self.assertLess(time.monotonic(), deadline, "spawnd did not %s listening" % ("start" if listening else "stop"))
            select.select([], [], [], 0.02)

    def overload(self, d):
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            self.wait_listening(d, False)
        self.wait_listening(d, True)

    def test_a_listener_in_use_does_not_stop_spawnd(self):
        """Another socket takes the port of the second listener at "users max": each re-bind fails for it."""
        for protocol, kind in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM)):
            with self.subTest(held=protocol):
                d = self.start_daemon(POLICY, spawnd=self.SPAWND, listen={"held": "protocol = " + protocol},
                                      name="held-" + protocol)
                self.take_ports(d, [d.ports["held"]], kind)
                self.wait_listening(d, True)
                for _ in range(self.CYCLES):
                    self.overload(d)

    def take_ports(self, d, ports, kind=socket.SOCK_STREAM):
        """Overload d, then let other sockets take ports before the user leaves."""
        others = []
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            for port in ports:
                self.wait_listening(d, False, port if kind == socket.SOCK_STREAM else None)    # spawnd closes all at once
                other = socket.socket(socket.AF_INET, kind)
                self.addCleanup(other.close)
                if kind == socket.SOCK_STREAM:  # the connection of c still uses the port of the first listener
                    other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        other.bind((d.address, port))
                        break
                    except OSError as e:
                        # close() removes the descriptor before it releases the socket
                        if e.errno != errno.EADDRINUSE or time.monotonic() > deadline:
                            raise
                        select.select([], [], [], 0.02)
                if kind == socket.SOCK_STREAM:
                    other.listen(1)
                others.append(other)
        return others

    def test_spawnd_exits_if_no_listener_binds_again(self):
        """Another socket takes the port while spawnd is at "users max": spawnd has no listener left and exits."""
        d = self.start_daemon(POLICY, check=False, spawnd=self.SPAWND)
        self.take_ports(d, [d.port])
        self.assertEqual(d.proc.wait(10), EX_TEMPFAIL)

    def test_a_listener_with_bind_retry_delay_keeps_spawnd(self):
        """Both ports are taken, but one listener has "bind retry delay": spawnd stays and binds it when it is free again."""
        # check=False: the crash detectors probe the first listener, which has no retry
        d = self.start_daemon(POLICY, check=False, spawnd=self.SPAWND, listen={"retry": "bind retry delay = 1"})
        _, other = self.take_ports(d, [d.port, d.ports["retry"]])
        # spawnd sets this process title after the re-bind and the exit check
        deadline = time.monotonic() + 5
        while b"accepting" not in open("/proc/%d/cmdline" % d.pid, "rb").read():
            self.assertIsNone(d.proc.poll(), "spawnd exited with code %s" % d.proc.returncode)
            self.assertLess(time.monotonic(), deadline, "spawnd did not bind again after the user left")
            select.select([], [], [], 0.02)
        other.close()
        self.wait_listening(d, True, d.ports["retry"])
        with d.connect(listener="retry") as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    def test_bind_retry_at_the_user_limit(self):
        """A "bind retry delay" retry at the limit binds nothing: spawnd binds the listener when the user leaves."""
        other = socket.create_server(("127.0.0.1", free_port("127.0.0.1")))
        self.addCleanup(other.close)
        port = other.getsockname()[1]
        retry = "\tlisten { address = 127.0.0.1 port = %d bind retry delay = 1 }\n" % port
        d = self.start_daemon(POLICY, spawnd=self.SPAWND + retry)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            self.wait_listening(d, False)
            other.close()
            select.select([], [], [], 2.5)  # no trace of a retry that binds nothing: wait for two of them
            self.assertNotIn((port, TCP_LISTEN), tcp_fds(d.pid), "a retry bound the listener at the user limit")
        self.wait_listening(d, True, port)
        with Connection((d.address, port), d.key, timeout=5.0) as t:
            self.assertEqual(t.pap("alice", "alicepw").status_name, "PASS")
        self.wait_listening(d, True)    # this user filled the limit again


class ListenerAtTheStart(DaemonTestCase):
    """At its first start, spawnd exits with EX_TEMPFAIL if a listener without "bind retry delay" is not bound.

    Before, spawnd ran on without the listener and wrote the error only to syslog. In the foreground (not from inetd)
    it now also writes the failed bind() or listen() and the exit to stderr. A listener with "bind retry delay" keeps
    spawnd running, and a new image after SIGHUP runs on without a new listener that does not bind.
    """

    CONFIG = None
    PATH_IDS = "TACTEST_PATH_IDS"  # set in the namespace of test_path_listener_ids_in_a_namespace()

    def held(self, protocol="TCP"):
        """A test port in use (not from the ephemeral range: a test can free it, and no client takes it then)."""
        kind = socket.SOCK_DGRAM if protocol == "UDP" else socket.SOCK_STREAM
        s = socket.socket(socket.AF_INET, kind)
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", (free_udp_port if protocol == "UDP" else free_port)("127.0.0.1")))
        if protocol == "TCP":
            s.listen(1)
        return s, s.getsockname()[1]

    def line(self, port, call="bind to"):
        return "%s [127.0.0.1]:%d failed: %s\n" % (call, port, os.strerror(errno.EADDRINUSE))

    def exit_line(self, port):
        return 'listener [127.0.0.1]:%d is not bound and has no "bind retry delay". Exiting.\n' % port

    def text(self, path):
        with open(path, errors="replace") as f:
            return f.read()

    def wait_line(self, d, line, path=None):
        """Off Linux, start() can return before spawnd tried the later listeners."""
        path = path or d.stderr_path
        wait_for(self, lambda: line in self.text(path), lambda: "%r not in %s:\n%s" % (line, path, self.text(path)))

    def spawn(self, listener, stdin=subprocess.DEVNULL, stderr=None, preexec_fn=None, env=None, asan_options="",
              extra="", check=True, policy=POLICY):
        """spawnd with a listener of the listener text on 127.0.0.1, started here; its stdout file.

        Returns when spawnd has a worker (it bound its listeners) or has exited. check=False: spawnd exits on purpose,
        so the crash detectors do not run at the end (as start_daemon()). Else the first listener of the template gets
        a free port, for the probe of the crash detectors; with check=False it has port 0.
        """
        d = Daemon(policy, name=self.id().split(".")[-1], spawnd=extra + "\tlisten { address = 127.0.0.1 %s }\n" % listener)
        d.port = free_port("127.0.0.1") if check else 0
        d.baseline = None
        d.write_config()
        stdout = os.path.join(d.tmp, "stdout.log")
        start = detect.Position(d)
        with open(d.stderr_path, "ab") as f, open(stdout, "ab") as out:
            env = {**sanitizer_env(d.tmp), **(env or {})}
            env["ASAN_OPTIONS"] += asan_options
            d.proc = subprocess.Popen([binary(), "-f", d.cfg], stdin=stdin, stdout=out, stderr=f if stderr is None else stderr,
                                      env=env, preexec_fn=preexec_fn)
        self._scratch.append(d)
        self.addCleanup(self._finish_daemon, d, check)
        wait_for(self, lambda: d.workers() or d.proc.poll() is not None, "spawnd did not start a worker or exit")
        if check:
            d.baseline = detect.Baseline(d, since=start)
        return d, stdout

    def wrapper(self, source):
        """An LD_PRELOAD library made from source."""
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            raise unittest.SkipTest("no C compiler for the wrapper")
        lib = os.path.join(tempfile.mkdtemp(prefix="tactest-wrapper-", dir=os.environ.get("TACTEST_WORKDIR")), "wrapper.so")
        self.addCleanup(shutil.rmtree, os.path.dirname(lib))
        if any(c in lib for c in " :"):  # LD_PRELOAD splits its list there
            raise unittest.SkipTest("the path of the wrapper has a space or a colon: %s" % lib)
        with open(lib[:-3] + ".c", "w") as f:
            f.write(source)
        subprocess.run([cc, "-shared", "-fPIC", "-o", lib, lib[:-3] + ".c", "-ldl"], check=True)
        return lib

    def assert_exit(self, d):
        try:
            self.assertEqual(d.proc.wait(10), EX_TEMPFAIL, self.text(d.stderr_path))
        except subprocess.TimeoutExpired:
            self.fail("spawnd runs on without the listener:\n" + self.text(d.stderr_path))

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
    def test_exit_when_a_listener_does_not_bind(self):
        """spawnd exits before it forks a worker (FORK_LOG gets a byte for each fork() of spawnd)."""
        lib = self.wrapper(FORK_LOG)
        for protocol in ("TCP", "UDP"):
            with self.subTest(held=protocol):
                _, port = self.held(protocol)
                log = os.path.join(os.path.dirname(lib), "forks-" + protocol)
                # a gcc build: the wrapper comes before libasan
                d, stdout = self.spawn("port = %d protocol = %s" % (port, protocol), env={"LD_PRELOAD": lib, "FORK_LOG": log},
                                       asan_options=":verify_asan_link_order=0", check=False)
                self.assert_exit(d)
                self.assertFalse(os.path.exists(log), "spawnd forked before it exited")
                self.assertIn(self.line(port) + self.exit_line(port), self.text(d.stderr_path))
                self.assertEqual(self.text(stdout), "")

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
    def test_exit_when_listen_fails(self):
        """Another socket with SO_REUSEADDR can bind the port too and listen first: listen() of spawnd fails."""
        lib = self.wrapper(LISTEN_FAILS)
        # the second listen() fails; a gcc build: the wrapper comes before libasan
        d, _ = self.spawn("port = 0", env={"LD_PRELOAD": lib, "LISTEN_FAILS": "2"}, asan_options=":verify_asan_link_order=0",
                          check=False)
        self.assert_exit(d)
        self.assertIn(self.line(0, "listen on") + self.exit_line(0), self.text(d.stderr_path))

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_closed_stderr_pipe(self):
        """No reader on the stderr pipe: the lines do not end spawnd by SIGPIPE, it exits with EX_TEMPFAIL."""
        _, port = self.held()
        r, w = os.pipe()
        os.close(r)
        try:
            d, _ = self.spawn("port = %d" % port, stderr=w, check=False)
        finally:
            os.close(w)
        self.assert_exit(d)

    @unittest.skipUnless(LINUX, "reads /proc/<pid>/fd")
    def test_closed_stderr_at_the_start(self):
        """A closed descriptor 2 gets /dev/null: no file that spawnd opens later (syslog, pid file) gets the line."""
        _, port = self.held()
        d, _ = self.spawn("port = %d bind retry delay = 1" % port, preexec_fn=lambda: os.close(2))
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        self.assertEqual(os.readlink("/proc/%d/fd/2" % d.pid), os.devnull)

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_debug_redirect_file(self):
        """"debug redirect" makes stderr a file with a buffer: the line is in the file while spawnd runs."""
        _, port = self.held()
        tmp = tempfile.mkdtemp(prefix="tactest-redirect-", dir=os.environ.get("TACTEST_WORKDIR"))
        self.addCleanup(shutil.rmtree, tmp)
        redirect = os.path.join(tmp, "redirect.log")
        # port 0 for the first listener: Daemon.start() cannot see a taken port in the redirect file
        d, _ = self.spawn("port = %d bind retry delay = 1" % port, extra='\tdebug redirect = "%s"\n' % redirect)
        self.wait_line(d, self.line(port), redirect)
        self.assertIsNone(d.proc.poll())

    @unittest.skipUnless(LINUX, "tcp_fds() reads /proc")
    def test_bind_retry_delay_keeps_spawnd(self):
        """The retries of "bind retry delay" write nothing to stderr, and the listener binds when the port is free."""
        s, port = self.held()
        d = self.start_daemon(POLICY, spawnd="\tlisten { address = 127.0.0.1 port = %d bind retry delay = 1 }\n" % port)
        select.select([], [], [], 2.5)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        last = lambda: self.text(d.stderr_path).rsplit("Exiting.\n", 1)[-1]  # noqa: E731 (not a failed start attempt)
        self.assertEqual(last().count(self.line(port)), 1, self.text(d.stderr_path))
        s.close()
        wait_for(self, lambda: (port, TCP_LISTEN) in tcp_fds(d.pid), "spawnd did not bind the port when it was free")
        self.assertEqual(last().count(self.line(port)), 1, self.text(d.stderr_path))

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_from_inetd(self):
        """The same exit from inetd, but no line: inetd gives the listener as descriptors 0, 1 and 2."""
        _, port = self.held()
        inetd = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(inetd.close)
        d, stdout = self.spawn("port = %d" % port, stdin=inetd, check=False)
        self.assert_exit(d)
        self.assertEqual(self.text(d.stderr_path) + self.text(stdout), "")

    def path_listener(self, options=""):
        """A path in a new directory, and its listener."""
        tmp = tempfile.mkdtemp(prefix="tactest-path-", dir="/tmp")  # sun_path has 108 bytes
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "sock")
        # the peer of a Unix socket has no address: a proxy header gives the device
        return path, '\tlisten { path = "%s" haproxy = yes %s }\n' % (path, options)

    def new_file_ids(self, directory):
        """The user and the group that a new file in directory gets."""
        fd, probe = tempfile.mkstemp(dir=directory)
        os.close(fd)
        st = os.lstat(probe)
        os.unlink(probe)
        return st.st_uid, st.st_gid

    def answers(self, path):
        path_listener_answers(self, path)

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_path_listener_binds_and_answers(self):
        """Without "userid", "groupid" and "mode", the socket has the ids of a new file and the mode of the umask 022."""
        path, listener = self.path_listener()
        d, _ = self.spawn("port = 0", extra=listener)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        st = os.lstat(path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual((st.st_uid, st.st_gid), self.new_file_ids(os.path.dirname(path)))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o755)
        self.answers(path)

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_path_listener_ids_and_mode(self):
        """"userid" sets the owner, "groupid" the group (a group of the test user that is not its own), "mode" the mode."""
        egid = os.getegid()
        tmp = tempfile.mkdtemp(prefix="tactest-group-", dir="/tmp")  # the test user can remove a probe of another user
        self.addCleanup(shutil.rmtree, tmp)
        fd, probe = tempfile.mkstemp(dir=tmp)
        os.close(fd)
        # a second group of the test user; root can give any group
        for gid in sorted(set(os.getgroups()) - {egid}) + [g for g in range(1, 1000) if g != egid]:
            try:
                os.chown(probe, -1, gid)
                break
            except OSError:
                pass
        else:
            self.skipTest("the test user has no second group that it can give a file (the port space maps one group)")
        uid = os.geteuid()
        for other in (u for u in range(1, 1000) if u != uid):  # root can give another user
            try:
                os.chown(probe, other, -1)
                uid = other
                break
            except OSError:
                pass
        # 0666: root without CAP_DAC_OVERRIDE can connect to a socket of another user
        path, listener = self.path_listener("userid = %d groupid = %d mode = 0666" % (uid, gid))
        # as root without CAP_FOWNER (the systemd unit): chmod() must come before lchown() to another user
        drop = uid != os.geteuid() and has_caps(3, 8)  # CAP_FOWNER, and CAP_SETPCAP to drop it
        d, _ = self.spawn("port = 0", extra=listener, preexec_fn=drop_cap_fowner if drop else None)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        st = os.lstat(path)
        self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (uid, gid, 0o666))
        self.answers(path)

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "Daemon.workers() reads /proc; a user namespace (unshare)")
    def test_path_listener_ids_in_a_namespace(self):
        """As uid 0 with gid 4242 (only these ids are mapped): "groupid = 4242" is the group, and without ids no chown().

        Before, "groupid = 4242" called chown(path, 4242, 0), and no ids called chown(path, 0, 0): both fail with EINVAL
        in the namespace, and spawnd exits.
        """
        if not os.environ.get(self.PATH_IDS):
            run_in_namespace(self, self.id(), {self.PATH_IDS: "1"}, None,
                             unshare=["unshare", "--user", "--map-user=0", "--map-group=4242"])
            return
        self.assertEqual((os.geteuid(), os.getegid()), (0, 4242))
        path, first = self.path_listener("groupid = 4242 mode = 0660")
        plain, second = self.path_listener()
        d, _ = self.spawn("port = 0", extra=first + second)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        # the plain socket has the ids of a new file there (a setgid directory gives its group)
        for p, ids, mode in ((plain, self.new_file_ids(os.path.dirname(plain)), 0o755), (path, (0, 4242), 0o660)):
            with self.subTest(path=p):
                st = os.lstat(p)
                self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), ids + (mode,))
                self.answers(p)

    def refused_id(self, which):
        """("<which> = <id>", env): an id that chown() refuses (EINVAL in a namespace that does not map it), else
        SOCKET_CALL_FAILS makes lchown() fail (root can give each id)."""
        tmp = tempfile.mkdtemp(prefix="tactest-ids-", dir="/tmp")  # the test user can remove a probe of another user
        try:
            fd, probe = tempfile.mkstemp(dir=tmp)
            os.close(fd)
            for i in range(1, 1000):
                try:
                    os.chown(probe, *((i, -1) if which == "userid" else (-1, i)))
                except OSError:
                    return "%s = %d" % (which, i), {}
        finally:
            shutil.rmtree(tmp)
        return "%s = 4242" % which, {"LD_PRELOAD": self.wrapper(SOCKET_CALL_FAILS), "SOCKET_CALL_FAILS": "chown"}

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
    def test_exit_when_chown_of_a_path_fails(self):
        """A user or a group that spawnd cannot give the socket: spawnd removes it and exits, as for a failed bind.

        With "bind retry delay", spawnd runs on without the listener and tries again.
        """
        line = "chown of %%s failed: (%s|%s)\n" % (os.strerror(errno.EPERM), os.strerror(errno.EINVAL))
        for which in ("userid", "groupid"):
            with self.subTest(which=which):
                option, env = self.refused_id(which)
                path, listener = self.path_listener(option)
                # a gcc build: a wrapper comes before libasan
                d, _ = self.spawn("port = 0", extra=listener, env=env, asan_options=":verify_asan_link_order=0", check=False)
                self.assert_exit(d)
                self.assertRegex(self.text(d.stderr_path), line % re.escape(path))
                self.assertFalse(os.path.lexists(path), "spawnd left the socket on the path")
        option, env = self.refused_id("groupid")
        path, listener = self.path_listener(option + " bind retry delay = 1")
        d, _ = self.spawn("port = 0", extra=listener, env=env, asan_options=":verify_asan_link_order=0")
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        self.assertRegex(self.text(d.stderr_path), line % re.escape(path))

        def marker():
            """A file on the path, made while no socket of a retry is there."""
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
                return True
            except FileExistsError:
                return False

        def fds():
            return len(os.listdir("/proc/%d/fd" % d.pid))

        # a retry removes the file before bind(); the second marker needs the socket of that retry removed, and its
        # removal needs one more retry (a bound socket ends the retries)
        for cycle in range(2):
            wait_for(self, marker, "the socket of a retry stays on the path", timeout=5)
            wait_for(self, lambda: not os.path.lexists(path), "spawnd did not try the listener again", timeout=5)
            if not cycle:
                first = min(fds() for _ in range(5))  # a retry holds its socket for a moment
        wait_for(self, lambda: fds() <= first, "a retry kept its socket open", timeout=2)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
    def test_path_listener_without_ids_calls_no_chown(self):
        """Without "userid" and "groupid", spawnd calls no chown() or lchown() (SOCKET_CALL_LOG gets a line for each).
        The chmod() of "mode" shows that the wrapper is in use."""
        path, listener = self.path_listener("mode = 0600")
        lib = self.wrapper(SOCKET_CALL_FAILS)
        log = os.path.join(os.path.dirname(lib), "calls")
        d, _ = self.spawn("port = 0", extra=listener, asan_options=":verify_asan_link_order=0",
                          env={"LD_PRELOAD": lib, "SOCKET_CALL_LOG": log})
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        self.assertTrue(stat.S_ISSOCK(os.lstat(path).st_mode))
        self.assertEqual(self.text(log).split(), ["chmod"], "the socket calls of spawnd")

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc; the wrapper links libdl")
    def test_exit_when_chmod_of_a_path_fails(self):
        """chmod() of its own socket does not fail for spawnd here: SOCKET_CALL_FAILS makes it fail, as for chown()."""
        lib = self.wrapper(SOCKET_CALL_FAILS)
        path, listener = self.path_listener("mode = 0600")
        # a gcc build: the wrapper comes before libasan
        d, _ = self.spawn("port = 0", extra=listener, env={"LD_PRELOAD": lib, "SOCKET_CALL_FAILS": "chmod"},
                          asan_options=":verify_asan_link_order=0", check=False)
        self.assert_exit(d)
        self.assertIn("chmod of %s failed: %s\n" % (path, os.strerror(errno.EPERM)), self.text(d.stderr_path))
        self.assertFalse(os.path.lexists(path), "spawnd left the socket on the path")

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_unix_peer_is_no_device(self):
        """Without "haproxy", the peer of a Unix socket has no address: "::/0" does not match it, and tac_plus-ng rejects
        it as an unknown host. Before, the zero address matched "::/0"."""
        # a device that matches each address; with "haproxy auto-detect", before, it made the Unix peer a trusted proxy
        for option, header in (("", b""), ("haproxy auto-detect = yes", proxy_v2("127.0.0.1", "127.0.0.1"))):
            with self.subTest(option=option):
                path, _ = self.path_listener()
                d, _ = self.spawn("port = 0", extra='\tlisten { path = "%s" }\n' % path,
                                  policy=POLICY + "\tdevice anyip { address = ::/0 key = tactest %s }\n" % option)
                self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(path)
                    c = Connection(("127.0.0.1", 0), "tactest", sock=s, timeout=10.0)
                    c.tls, c.key = False, b"tactest"  # sock= is for TLS sockets; this one is plain
                    with self.assertRaises((Closed, ConnectionError)):  # a reject can come before the first write
                        s.sendall(header)
                        c.pap("alice", "alicepw")

    def test_acl_with_a_path_listener(self):
        """An ACL cannot match the peer of a Unix socket (no IP address): before, it permitted each such peer."""
        path, listener = self.path_listener()
        d, _ = self.spawn("port = 0", extra="\tdeny 0.0.0.0/0\n\tdeny ::/0\n" + listener, check=False)
        try:
            code = d.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.answers(path)
            self.fail("spawnd runs, and an ACL that denies each address does not apply to the path listener")
        # the parse error goes to syslog; test_parse.PathListener.test_acl reads its text
        self.assertEqual(code, os.EX_CONFIG, self.text(d.stderr_path))
        self.assertFalse(os.path.lexists(path), "spawnd bound the path listener")

    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_path_listener_own_group(self):
        """"groupid" with the group of spawnd: before, it went to the user id, and chown() failed where uid != gid."""
        path, listener = self.path_listener("groupid = %d" % os.getegid())
        d, _ = self.spawn("port = 0", extra=listener)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        st = os.lstat(path)
        self.assertEqual((st.st_uid, st.st_gid), (os.geteuid(), os.getegid()))

    @needs_syslog
    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_path_listener_without_reuse_port(self):
        """"reuse-port" does not apply to a Unix socket: spawnd does not try SO_REUSEPORT on it (Linux 6.7 refuses it)."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                self.skipTest("this kernel takes SO_REUSEPORT on a Unix socket: no error to look for")
            except OSError:
                pass
        if syslog_outside(self):
            return
        log = Syslog(self)
        path, listener = self.path_listener()
        d, _ = self.spawn("port = 0", extra="\treuse-port = yes\n" + listener)
        self.assertIsNone(d.proc.poll(), self.text(d.stderr_path))
        self.answers(path)
        # the line of the bind comes after the setsockopt() call
        wait_for(self, lambda: any(path.encode() in m for m in log.messages), lambda: "no line for %s in %r" % (path, log.messages))
        self.assertEqual([m for m in log.messages if b"SO_REUSEPORT" in m], [])

    def long_path_listener(self, options=""):
        """A path of more than 45 bytes (INET6_ADDRSTRLEN) in a directory that does not exist yet, and its listener."""
        path, _ = self.path_listener()
        path = os.path.join(os.path.dirname(path), "d" * 40, "sock")
        self.assertLess(len(path), 108)  # sun_path
        return path, '\tlisten { path = "%s" haproxy = yes %s }\n' % (path, options)

    def assert_once(self, log, line, start=0):
        """line is in one message after message start."""
        messages = log.messages[start:]
        self.assertEqual(sum(line.encode() in m for m in messages), 1, "%r in %r" % (line, messages))

    def assert_failed_once(self, log, path, start=0):
        """One failed bind of path after message start: the line of the error and the line of the path."""
        self.assert_once(log, "bind (", start)
        self.assert_once(log, "bind to %s failed" % path, start)

    def wait_syslog(self, log, line, start=0):
        """Wait for the line after message start; after two more retries (bind retry delay = 1), still one line."""
        wait_for(self, lambda: any(line.encode() in m for m in log.messages[start:]),
                 lambda: "%r not in %r" % (line, log.messages[start:]))
        select.select([], [], [], 2.5)
        self.assert_once(log, line, start)

    def wait_path_listening(self, d, path):
        """The line of the bind comes before listen()."""
        wait_for(self, lambda: path_sockets(d.pid, path), "spawnd does not listen on " + path)

    @needs_syslog
    @unittest.skipUnless(LINUX, "Daemon.workers() reads /proc")
    def test_path_listener_logs_its_path(self):
        """The bind lines of a path longer than INET6_ADDRSTRLEN give the path, not "[(null)]:0"."""
        if syslog_outside(self):
            return
        log = Syslog(self)
        path, listener = self.long_path_listener("bind retry delay = 1")
        d, _ = self.spawn("port = 0", extra=listener)
        self.wait_syslog(log, "bind to %s failed. Will retry every 1 seconds." % path)
        os.mkdir(os.path.dirname(path))
        self.wait_syslog(log, "bind to [%s]:0 succeeded" % path)
        self.assert_failed_once(log, path)  # the bind line comes after each line of a failed retry
        self.wait_path_listening(d, path)
        self.answers(path)
        self.assertEqual([m for m in log.messages if b"(null)" in m], [])

    @needs_syslog
    @unittest.skipUnless(LINUX, "tcp_fds() reads /proc")
    def test_a_bind_failure_after_a_bind_is_logged_again(self):
        """A bind that fails after the listener was bound gets a line again ("overload = reset" binds it again).

        Before, the "log once" flag of the first failure stayed set after the bind, and spawnd logged no later failure.
        """
        if syslog_outside(self):
            return
        log = Syslog(self)
        path, listener = self.long_path_listener("bind retry delay = 1")
        failed, bound = "bind to %s failed. Will retry every 1 seconds." % path, "bind to [%s]:0 succeeded" % path
        d, _ = self.spawn("port = 0", extra="\toverload = reset\n\tspawn { users max = 1 }\n" + listener)
        self.wait_syslog(log, failed)
        os.mkdir(os.path.dirname(path))
        self.wait_syslog(log, bound)
        self.assert_failed_once(log, path)  # the bind line comes after each line of a failed retry
        start = len(log.messages)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
            wait_for(self, lambda: (d.port, TCP_LISTEN) not in tcp_fds(d.pid), "spawnd did not close its listeners")
            shutil.rmtree(os.path.dirname(path))
        self.wait_syslog(log, failed, start)
        os.mkdir(os.path.dirname(path))
        self.wait_syslog(log, bound, start)
        self.assert_failed_once(log, path, start)
        self.wait_path_listening(d, path)  # no login: it would fill the user limit and close the listeners again


SCM_DONE, SCM_KEEPALIVE, SCM_DYING, SCM_MAX = 0, 1, 3, 5  # enum scm_token in mavis/scm.h


@unittest.skipUnless(LINUX, "the process titles are read through /proc")
class WorkerLowersTheUserLimit(DaemonTestCase):
    """A worker with fewer than 240 descriptors lowers "users max" (SCM_MAX), and with it the user limit of spawnd.

    spawnd lowered "users max", but kept its total limit. When all workers had the lower number of users, spawnd took
    one more connection, found no worker for it and stopped ("BUG"). At the limit, its title said "accepting".
    """

    def low_descriptor_spawn(self, spawn):
        """The workers get 40 descriptors: a worker takes a quarter of them as users (SCM_MAX of 10).

        Not spawnd: Linux compares the descriptors in flight of all processes of the user with the limit of the sender.
        """
        wrapper = self.scratch_file("worker", "#!/bin/sh\nulimit -n 40\nexec %s \"$@\"\n" % shlex.quote(binary()))
        os.chmod(wrapper, 0o755)
        return '\tspawn { exec = "%s" %s }\n' % (wrapper.replace("%", "%%"), spawn)  # ostypef() reads "%" in the path

    def wait_title(self, d, text):
        wait_for(self, lambda: text in process_title(d.pid), lambda: "%r not in the title of spawnd: %r" % (text, process_title(d.pid)))

    def worker_users(self, d):
        """The user counts in the titles of the workers; -1 for a worker that has not set its title yet."""
        counts = [re.search(rb": (\d+) connection", process_title(pid)) for pid in d.workers()]
        return sorted(int(m.group(1)) if m else -1 for m in counts)

    def wait_worker_users(self, d, want):
        wait_for(self, lambda: self.worker_users(d) == want, lambda: "the users of the workers: %r" % self.worker_users(d))

    def start_two_workers(self, start_daemon):
        """A daemon with "instances min = 1 instances max = 2", and a cleanup for the retirement after the test."""
        d = start_daemon(POLICY, spawnd=self.low_descriptor_spawn("instances min = 1 instances max = 2 users max = 60"))
        self.addCleanup(retire_idle_workers, self, d)  # runs after the closes of the connections
        return d

    def test_spawnd_stops_accepting_at_the_lower_limit(self):
        d = self.start_two_workers(self.start_daemon)
        self.wait_title(d, b"0 connections, accepting up to 20 more")  # spawnd read SCM_MAX of the first worker
        conns = []
        for _ in range(20):
            conns.append(socket.create_connection(d.addr))
            self.addCleanup(conns[-1].close)
        wait_for(self, lambda: d.users() == 20, "spawnd does not count 20 users")
        late = self.connect(daemon=d, timeout=10.0)
        select.select([], [], [], 1.0)
        self.assertIsNone(d.proc.poll(), "spawnd stopped:\n" + d.stderr_tail())
        self.assertIn(b"20 connections, queueing new ones", process_title(d.pid))
        conns.pop().close()
        self.assertEqual(late.pap("alice", "alicepw").status_name, "PASS")
        late.close()
        conns.pop().close()
        self.wait_title(d, b"18 connections, accepting up to 2 more")

    def test_scm_max_after_more_users_than_the_lower_limit(self):
        """SCM_MAX comes after spawnd passed more users than the new limit: no new user goes to the full worker."""
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        hook.arm("pause-send-%d" % SCM_MAX)  # the first worker holds its SCM_MAX
        d = self.start_two_workers(hook.start_daemon)
        hook.wait(True)
        conns = []
        for _ in range(20):
            conns.append(socket.create_connection(d.addr))
            self.addCleanup(conns[-1].close)
        self.wait_title(d, b"20 connections, accepting up to 100 more")
        conns.append(socket.create_connection(d.addr))  # to a second worker, which sends SCM_MAX of 10
        self.addCleanup(conns[-1].close)
        self.wait_title(d, b"21 connections, queueing new ones")
        hook.go()
        self.wait_worker_users(d, [1, 20])
        late = self.connect(daemon=d, timeout=10.0)
        select.select([], [], [], 1.0)
        self.assertIsNone(d.proc.poll(), "spawnd stopped:\n" + d.stderr_tail())
        self.assertIn(b"21 connections, queueing new ones", process_title(d.pid))
        conns[0].close()  # 20 users: spawnd stays at the limit
        self.wait_title(d, b"20 connections, queueing new ones")
        self.wait_worker_users(d, [1, 19])
        select.select([], [], [], 1.0)
        self.assertEqual((self.worker_users(d), d.users()), ([1, 19], 20))
        conns[1].close()  # the first worker: 18 users, above its limit of 10
        self.assertEqual(late.pap("alice", "alicepw").status_name, "PASS")
        self.wait_worker_users(d, [2, 18])
        self.wait_title(d, b"20 connections, queueing new ones")
        self.assertIsNone(d.proc.poll(), "spawnd stopped:\n" + d.stderr_tail())

    def test_title_when_the_limit_is_lowered_at_the_limit(self):
        """spawnd passes "users max" connections to a worker that holds its SCM_MAX."""
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        hook.arm("pause-send-%d" % SCM_MAX)  # in the worker: spawnd sends no SCM_MAX
        d = hook.start_daemon(POLICY, spawnd=self.low_descriptor_spawn("instances min = 1 instances max = 1 users max = 12"))
        hook.wait(True)
        conns = []
        for _ in range(12):
            conns.append(socket.create_connection(d.addr))
            self.addCleanup(conns[-1].close)
        self.wait_title(d, b"12 connections, queueing new ones")
        hook.go()
        conns[0].close()  # spawnd reads its SCM_DONE after SCM_MAX
        wait_for(self, lambda: d.users() == 11, "spawnd did not count the end of a user")
        self.assertIn(b"11 connections, queueing new ones", process_title(d.pid))
        for c in conns[1:3]:
            c.close()
        self.wait_title(d, b"9 connections, accepting up to 1 more")


@unittest.skipUnless(LINUX, "the process titles are read through /proc")
class SingleProcessUserLimit(DaemonTestCase):
    """"single process = yes": the user limit of spawnd is "users max".

    spawnd computed its limit as "users max" times "instances max" before it set one instance for this mode.
    """

    def test_limit(self):
        d = self.start_daemon(POLICY, spawnd="\tsingle process = yes\n\toverload = close\n"
                              "\tspawn { instances max = 4 users max = 2 }\n")
        wait_for(self, lambda: b"accepting up to 2 more" in process_title(d.pid),
                 "the title of spawnd: %r" % process_title(d.pid))
        held = [self.connect(daemon=d, timeout=5.0) for _ in range(2)]
        for c in held:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        third = self.connect(daemon=d, timeout=5.0)
        with self.assertRaises((OSError, Closed, ProtocolError), msg="spawnd took a third user"):
            third.pap("alice", "alicepw")
        held[0].close()
        wait_for(self, lambda: d.users() == 1, "spawnd still counts the user that ended")
        self.assertEqual(self.connect(daemon=d, timeout=5.0).pap("alice", "alicepw").status_name, "PASS")


@unittest.skipUnless(LINUX, "processes are found through /proc")
class SendErrorRetiresTheWorker(DaemonTestCase):
    """A send to spawnd that fails with an error other than a full socket: the worker retires with SCM_DYING.

    The count of spawnd for the worker was then wrong. After a temporary error, the SCM_DONE count that waited was
    lost and the worker did not retire; after a failed SCM_DONE or SCM_KEEPALIVE, the worker retired, but sent no
    SCM_DYING, so spawnd counted its users until it exited.
    """

    def start(self, hook):
        d = hook.start_daemon(POLICY, check=False, spawnd="\tspawn { instances min = 1 instances max = 1 }\n")
        (worker,) = d.workers()
        d.baseline = None
        conns = [socket.create_connection(d.addr) for _ in range(2)]
        for c in conns:
            self.addCleanup(c.close)
        wait_for(self, lambda: d.users() == 2 and d.users(worker) == 2, "spawnd or the worker does not count 2 users")
        return d, worker, conns

    def sent(self, hook, name, worker):
        wait_for(self, lambda: os.path.exists(hook.path(name)), "no %s" % name)
        with open(hook.path(name)) as f:
            self.assertEqual(f.read(), str(worker), "%s of another process" % name)

    def retired(self, d, worker, conn):
        """spawnd counts no user of the worker (SCM_DYING); the worker retires, exits when idle, and a new one serves."""
        wait_for(self, lambda: d.users() == 0, "spawnd still counts the users of the worker", 5)
        wait_for(self, lambda: b"dying when idle" in process_title(worker), "the worker did not retire", 5)
        conn.close()
        wait_for(self, lambda: not alive(worker), "the retired worker did not exit when idle", 5)
        with self.connect(daemon=d, timeout=5.0) as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    def test_error_after_a_full_socket(self):
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        d, worker, conns = self.start(hook)
        hook.arm("full-send-%d" % SCM_DONE)
        conns[1].close()
        self.sent(hook, "full-sent-%d" % SCM_DONE, worker)
        hook.arm("nomem-send-%d" % SCM_DONE)
        os.unlink(hook.path("full-send-%d" % SCM_DONE))  # full-send-N comes first in the hook
        self.sent(hook, "nomem-sent-%d" % SCM_DONE, worker)  # retry_waiting()
        os.unlink(hook.path("nomem-send-%d" % SCM_DONE))
        self.retired(d, worker, conns[0])

    def test_failed_done(self):
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        d, worker, conns = self.start(hook)
        hook.arm("nomem-send-%d" % SCM_DONE)
        conns[1].close()
        self.sent(hook, "nomem-sent-%d" % SCM_DONE, worker)
        os.unlink(hook.path("nomem-send-%d" % SCM_DONE))
        self.retired(d, worker, conns[0])

    def test_no_retry_after_the_end_of_spawnd(self):
        """EPIPE, as after the end of spawnd: no SCM_DYING waits (each retry would fail, and log a line)."""
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        d, worker, conns = self.start(hook)
        hook.arm("fail-send-%d" % SCM_DONE)
        hook.arm("fail-send-%d" % SCM_DYING)
        conns[1].close()
        self.sent(hook, "fail-sent-%d" % SCM_DONE, worker)
        wait_for(self, lambda: b"dying when idle" in process_title(worker), "the worker did not retire", 5)
        select.select([], [], [], 2.5)  # more than two retries
        self.assertFalse(os.path.exists(hook.path("fail-sent-%d" % SCM_DYING)), "the worker tried to send SCM_DYING")
        os.unlink(hook.path("fail-send-%d" % SCM_DONE))
        os.unlink(hook.path("fail-send-%d" % SCM_DYING))
        conns[0].close()
        wait_for(self, lambda: not alive(worker), "the retired worker did not exit when idle", 5)

    def test_failed_keepalive(self):
        from test_radius_udp_queue import SpawndHook
        hook = SpawndHook(self)
        d, worker, conns = self.start(hook)
        conns[1].close()
        wait_for(self, lambda: d.users() == 1, "spawnd still counts the user that ended")
        hook.arm("nomem-send-%d" % SCM_KEEPALIVE)
        self.sent(hook, "nomem-sent-%d" % SCM_KEEPALIVE, worker)  # each "cleanup interval" (2 s)
        os.unlink(hook.path("nomem-send-%d" % SCM_KEEPALIVE))
        self.retired(d, worker, conns[0])


# LD_PRELOAD: each fork() in the parent appends a byte to the file FORK_LOG
FORK_LOG = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

pid_t fork(void)
{
    pid_t pid = ((pid_t (*)(void)) dlsym(RTLD_NEXT, "fork"))();
    const char *log = getenv("FORK_LOG");
    if (pid > 0 && log) {
        int fd = open(log, O_WRONLY | O_APPEND | O_CREAT, 0600);
        if (fd > -1) {
            if (write(fd, "f", 1) < 0) {}
            close(fd);
        }
    }
    return pid;
}
"""

# LD_PRELOAD: chmod(), or chown() and lchown() (SOCKET_CALL_FAILS = chmod or chown) of a socket fail with EPERM;
# SOCKET_CALL_LOG gets the name of each such call of a socket
SOCKET_CALL_FAILS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails(const char *call, const char *path)
{
    const char *which = getenv("SOCKET_CALL_FAILS"), *log = getenv("SOCKET_CALL_LOG");
    struct stat st;
    if (lstat(path, &st) || !S_ISSOCK(st.st_mode))
        return 0;
    if (log) {
        FILE *f = fopen(log, "a");
        if (f) {
            fprintf(f, "%s\n", call);
            fclose(f);
        }
    }
    if (which && !strcmp(which, call)) {
        errno = EPERM;
        return 1;
    }
    return 0;
}

int chmod(const char *path, mode_t mode)
{
    if (fails("chmod", path))
        return -1;
    return ((int (*)(const char *, mode_t)) dlsym(RTLD_NEXT, "chmod"))(path, mode);
}

int lchown(const char *path, uid_t uid, gid_t gid)
{
    if (fails("chown", path))
        return -1;
    return ((int (*)(const char *, uid_t, gid_t)) dlsym(RTLD_NEXT, "lchown"))(path, uid, gid);
}

int chown(const char *path, uid_t uid, gid_t gid)
{
    if (fails("chown", path))
        return -1;
    return ((int (*)(const char *, uid_t, gid_t)) dlsym(RTLD_NEXT, "chown"))(path, uid, gid);
}
"""

# LD_PRELOAD: call number LISTEN_FAILS of listen() fails with EADDRINUSE
LISTEN_FAILS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>

int listen(int fd, int backlog)
{
    static int calls;
    const char *n = getenv("LISTEN_FAILS");
    if (n && ++calls == atoi(n)) {
        errno = EADDRINUSE;
        return -1;
    }
    return ((int (*)(int, int)) dlsym(RTLD_NEXT, "listen"))(fd, backlog);
}
"""
