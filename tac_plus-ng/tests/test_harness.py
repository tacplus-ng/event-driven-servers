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

"""The harness checks itself: a green run must prove that crashes are seen.

Each test starts its own daemon, breaks it on purpose and asserts that the
detectors (tactest/detect.py) notice. Without these, a green run would not
show that a crash had been looked for.
"""

import ast
import contextlib
import errno
import glob
import io
import os
import resource
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import tactest
from tactest import (LINUX, SUPPRESSIONS, Closed, DaemonTestCase, ProtocolError, Syslog, config, detect,
                     needs_loopback_net, needs_syslog, needs_udp_diag, needs_unix_diag, needs_wchan, sanitizers,
                     syslog_outside, tls, wchan)
from tactest import daemon
from tactest.daemon import Daemon, endpoint, features_from_output, fstat_bound, proc_stat, sockstat_listening
import test_process

POLICY = """
	device single {
		address = 127.0.0.3
		key = tactest
		single-connection = yes
	}
	user alice {
		password login = clear alicepw
		password pap = clear alicepw
	}
	ruleset {
		rule { script { permit } }
	}
"""

UBSAN_WAIT = 5.0

# UBSan check name in ubsan.supp: the text of its runtime error
UBSAN_MESSAGES = {
    "bounds": "out of bounds for type",
    "nonnull-attribute": "null pointer passed as argument",
    "vla-bound": "variable length array bound evaluates to non-positive value",
    "signed-integer-overflow": "cannot be represented in type",
}


def _pap(d):
    with d.connect(timeout=2.0) as c:
        c.pap("alice", "alicepw")


def _author(d):
    with d.connect(timeout=2.0) as c:
        c.author("alice", ["service=shell", "cmd="])


def _acct(d):
    with d.connect(timeout=2.0) as c:
        c.acct("alice", ["task_id=1", "service=shell"])


def _two_sessions(d):
    """Two open sessions on one connection whose ids differ by more than INT_MAX.

    The ids read the same in either byte order, so the daemon compares
    0x7f00007f with (int) 0x80000080 on any host.
    """
    with d.connect(timeout=2.0, source="127.0.0.3", single_connect=True) as c:
        c.session(0x7F00007F).start(user="alice")
        c.session(0x80000080).start(user="alice")


# every reply type, and a connection with two sessions: each has its own findings
REQUESTS = (_pap, _author, _acct, _two_sessions)


def poll(fn, timeout):
    """Call fn() until it returns something true or the deadline passes."""
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value or time.monotonic() > deadline:
            return value
        select.select([], [], [], 0.05)


def suppressions(path=SUPPRESSIONS):
    """[(check, function)] of the active lines of a UBSan suppressions file."""
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                check, function = line.split(":", 1)
                out.append((check, function))
    return out


class Harness(DaemonTestCase):
    CONFIG = None       # every test starts and breaks its own daemon

    def start(self, body=POLICY, ports=(), **kw):
        """A daemon this test is about to break: no crash detectors at the end, but no leftovers either."""
        d = self.start_daemon(body, check=False, ports=ports, **kw)
        with d.connect() as c:          # make sure a worker serves this daemon
            self.assertTrue(c.pap("alice", "alicepw").ok)
        return d

    def only_worker(self, d):
        if not LINUX:
            self.skipTest("worker discovery needs /proc")
        # a worker on its way out may still be listed for a moment
        workers = poll(lambda: len(d.workers()) == 1 and d.workers(), 5)
        self.assertTrue(workers, "expected exactly one worker, got %s" % d.workers())
        return next(iter(workers))

    def test_harness_clean_daemon_has_no_problems(self):
        d = self.start()
        self.assertEqual(detect.Baseline(d).check(), [])

    def test_harness_detects_crash(self):
        """kill -SEGV of a worker: the debug-cmd marker sees it, or with ASan the sanitizer report."""
        d = self.start()
        base = detect.Baseline(d)
        os.kill(self.only_worker(d), signal.SIGSEGV)
        # ASan owns SIGSEGV (allow_user_segv_handler=0); otherwise the daemon's handler runs debug-cmd
        if "address" in sanitizers():
            detector, name = base.sanitizer, "sanitizer report"
        else:
            detector, name = base.marker, "debug-cmd marker"
        problems = poll(detector, 10)
        self.assertTrue(problems, "SIGSEGV of a worker went unnoticed by the %s" % name)
        print("\n  detected: %s" % problems[0].splitlines()[0], end=" ", flush=True)

    def test_harness_detects_abort(self):
        """SIGABRT is blocked in the worker and acted on in periodics: census, with polling."""
        d = self.start()
        base = detect.Baseline(d)
        os.kill(self.only_worker(d), signal.SIGABRT)
        self.assertTrue(poll(base.census, 15), "SIGABRT of a worker went unnoticed")

    def test_harness_forget_mavis_children_keeps_a_worker_gone_between_the_scans(self):
        """A worker that exits after snapshot() and before workers() stays in the census."""
        d = self.start()
        worker = self.only_worker(d)
        snapshot = d.snapshot

        def snapshot_then_kill():
            found = snapshot()
            os.kill(worker, signal.SIGKILL)
            self.assertTrue(poll(lambda: worker not in d.workers(), 10), "the worker did not exit")
            return found

        d.snapshot = snapshot_then_kill
        base = detect.Baseline(d)
        del d.snapshot
        self.assertIn(worker, base.processes)
        base.forget_mavis_children()
        self.assertEqual(base.census(), ["process %d below the master died during the test" % worker])

    def test_harness_detects_hang(self):
        d = self.start()
        base = detect.Baseline(d)
        worker = self.only_worker(d)
        os.kill(worker, signal.SIGSTOP)
        self.addCleanup(self._cont, worker)
        problems = base.hang()
        self.assertTrue(problems and "hung" in problems[0], problems)

    @staticmethod
    def _cont(pid):
        try:
            os.kill(pid, signal.SIGCONT)
        except OSError:
            pass

    def test_harness_detects_socket_held(self):
        d = self.start()
        base = detect.Baseline(d)
        self.only_worker(d)
        c = d.connect()
        self.addCleanup(c.close)
        self.assertTrue(c.pap("alice", "alicepw").ok)
        problems = base.sockets_held()
        self.assertTrue(problems and "TCP sockets" in problems[0], problems)
        c.close()
        self.assertEqual(base.sockets_held(), [])

    def test_harness_detects_report_between_tests(self):
        """A report written after one test's check is the next test's finding, not lost."""
        d = self.start()
        first = detect.Baseline(d)
        self.assertEqual(first.check(), [])
        with open(os.path.join(d.tmp, "crash.pids"), "a") as f:
            f.write("4242\n")
        second = detect.Baseline(d, since=first)
        self.assertEqual(len(second.marker()), 1, "lost between two tests")
        self.assertEqual(len(first.shutdown()), 1, "lost at shutdown")
        second.check()
        self.assertEqual(detect.Baseline(d, since=second).marker(), [], "reported twice")

    def test_harness_teardown_kills_detached_processes(self):
        """Workers setsid() and spawn MAVIS children: all must be gone after stop()."""
        if not LINUX:
            self.skipTest("process discovery needs /proc")
        # "exec = <path> <argv0> <args>": two children that never answer
        body = POLICY + """
	mavis module = external {
		exec = %s sleep 3600
		childs min = 2
		childs max = 2
	}
""" % shutil.which("sleep")
        d = self.start(body)
        worker = self.only_worker(d)
        procs = poll(lambda: len(d.descendants()) >= 3 and d.descendants(), 5)
        self.assertTrue(procs, "expected a worker and two MAVIS children, got %s" % d.descendants())
        # stop() has to find the children itself, as when a worker dies between two looks
        for pid in procs:
            if pid != worker:
                d.seen.pop(pid, None)
        # orphan the MAVIS children the way a crashing worker would
        os.kill(worker, signal.SIGKILL)
        children = [p for p in procs if p != worker]
        orphaned = poll(lambda: all((proc_stat(p) or ("X", 0))[1] != worker for p in children), 5)
        self.assertTrue(orphaned, "the MAVIS children were not reparented")
        self.assertEqual(d.stop(remove=False), [])
        survivors = [p for p, s in procs.items() if detect.alive(p, s)]
        self.assertEqual(survivors, [])

    def test_harness_retries_port_on_exit_75(self):
        """spawnd exits with EX_TEMPFAIL if it can't bind; start() then picks a new port."""
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            taken = busy.getsockname()[1]
            d = self.start(ports=[taken])
        self.assertEqual(d.exit_codes, [75])
        self.assertNotEqual(d.port, taken)

    def test_harness_reload_waits_for_new_generation(self):
        d = self.start()
        d.reload(POLICY.replace("alicepw", "newpw"))
        with d.connect() as c:
            self.assertTrue(c.pap("alice", "newpw").ok)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "FAIL")

    def _ubsan_run(self, path):
        """Start a daemon with the suppressions in path, send requests, wait for UBSan reports."""
        d = self.start_daemon(POLICY, check=False, suppressions=path,
                              name="ubsan-%s" % os.path.basename(path))
        base = detect.Baseline(d)
        for request in REQUESTS:
            try:
                request(d)
            except (OSError, Closed, ProtocolError):
                pass                    # halt_on_error=1 may stop the worker mid-reply
        # a finding outside the request path (io_poll) needs a periodic tick
        return poll(base.sanitizer, UBSAN_WAIT)

    @needs_loopback_net
    def test_harness_ubsan_suppressions_are_needed(self):
        """Every line of ubsan.supp still fires without it, and none fires with the whole file.

        An unused suppression is silently ignored, so a fixed finding would
        otherwise leave a line behind that hides the next one.
        """
        if "undefined" not in sanitizers():
            self.skipTest("built without UBSan")
        lines = suppressions()
        self.assertTrue(lines)
        self.assertEqual(self._ubsan_run(SUPPRESSIONS), [], "a finding ubsan.supp does not cover")
        for check, function in lines:
            with self.subTest(suppression="%s:%s" % (check, function)):
                path = os.path.join(self._scratch[0].tmp, "without-%s.supp" % function)
                with open(path, "w") as f:
                    f.writelines("%s:%s\n" % line for line in lines if line != (check, function))
                reports = "\n".join(self._ubsan_run(path))
                self.assertIn(check, UBSAN_MESSAGES, "add the runtime error text of %s to UBSAN_MESSAGES" % check)
                self.assertIn(UBSAN_MESSAGES[check], reports,
                              "drop %s:%s from ubsan.supp, it no longer fires" % (check, function))
                if "#0 " in reports:        # some reports come without a stack trace
                    self.assertIn(" in %s " % function, reports)


class SyslogPause(DaemonTestCase):
    CONFIG = None

    @needs_syslog
    @needs_wchan
    def test_failure_while_paused(self):
        """A test fails while Syslog is paused: its cleanups resume the reading, and its daemon stops on SIGTERM."""
        if syslog_outside(self):
            return
        daemons = []

        class Paused(DaemonTestCase):
            CONFIG = None

            def runTest(test):
                log = Syslog(test)
                d = test.start_daemon(test_process.POLICY, check=False)
                daemons.append(d)
                test_process.wait_for(test, d.workers, "no worker")
                (worker,) = d.workers()
                log.pause()
                # the master logs the end of the worker
                os.kill(worker, signal.SIGKILL)
                test_process.wait_for(test, lambda: wchan(d.pid) == "unix_wait_for_peer",
                                      "the master did not wait in syslog()")
                test.fail("failed on purpose")

        result = unittest.TestResult()
        Paused().run(result)
        self.assertEqual(result.errors, [])
        self.assertEqual([err.splitlines()[-1] for _, err in result.failures], ["AssertionError: failed on purpose"])
        # SIGTERM: terminate() exits with 0
        self.assertEqual([d.proc.returncode for d in daemons], [0])
        # kept for an unexpected failure
        for d in daemons:
            d.remove()


def quoted_source_values(source, name="TLS_OPTIONS"):
    """The lines of f-strings for name (a dict key or a keyword) that put a value in quotes.

    The LDAP back-ends evaluate TLS_OPTIONS as Perl or Python source: a
    quote in the value ends such a string. Make the literal of the value
    with repr() or perl_string().
    """
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Dict):
            values = [v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and k.value == name]
        elif isinstance(node, ast.keyword) and node.arg == name:
            values = [node.value]
        else:
            continue
        for value in values:
            parts = value.values if isinstance(value, ast.JoinedStr) else []
            for before, part in zip(parts, parts[1:]):
                if (isinstance(part, ast.FormattedValue) and isinstance(before, ast.Constant)
                        and before.value.endswith(("'", '"'))):
                    found.add(value.lineno)
    return sorted(found)


class ListenerPorts(DaemonTestCase):
    """Each listener of a daemon start gets its own port."""

    CONFIG = None
    LISTEN = {"a": "", "b": "", "c": "", "u1": "protocol = UDP", "u2": "protocol = UDP"}

    def test_distinct_ports(self):
        d = self.start_daemon(POLICY, udp=True, listen=self.LISTEN)
        tcp = [d.port] + [d.ports[n] for n in ("a", "b", "c")]
        udp = [d.udp_port] + [d.ports[n] for n in ("u1", "u2")]
        self.assertEqual(len(set(tcp)), len(tcp), tcp)
        self.assertEqual(len(set(udp)), len(udp), udp)

    def test_distinct_ports_when_the_block_wraps(self):
        """UDP is held on the first 4 ports of the block and TCP on the last 3, so the allocator comes back to the first port."""
        both = set()
        for _ in range(20):     # the test holds UDP on some of these ports, so they must be free for UDP too
            port = daemon.free_port("127.0.0.1")
            with contextlib.suppress(daemon.DaemonError):
                both.add(daemon.PortAllocator([port]).take("127.0.0.1", socket.SOCK_DGRAM))
        block = sorted(both)[:7]
        self.assertEqual(len(block), 7, block)
        allocator = daemon.PortAllocator(block)
        allocator.next = 0
        with contextlib.ExitStack() as held:
            for kind, ports in ((socket.SOCK_DGRAM, block[:4]), (socket.SOCK_STREAM, block[4:])):
                for port in ports:
                    s = held.enter_context(socket.socket(socket.AF_INET, kind))
                    s.bind(("127.0.0.1", port))
            with mock.patch.object(daemon, "_allocator", lambda: allocator):
                d = self.start_daemon(POLICY, udp=True, listen={"a": ""})
        self.assertEqual((d.port, d.udp_port, d.ports["a"], d.exit_codes), (block[0], block[4], block[1], []))


class TestPorts(unittest.TestCase):
    """free_port() and free_udp_port() give ports that the kernel does not give to bind(0) or connect().

    Each pytest-xdist worker has a block of its own, so the workers cannot take each other's ports either.
    """

    WORKERS = 4
    COUNT = 50

    def ports_of(self, worker, ephemeral=None, unprivileged=None):
        """COUNT TCP and COUNT UDP ports, in the order that the xdist worker with port block <worker> gets them.

        worker None is a run without xdist.

        A small block gives fewer ports, at least 1: they fill at most half of it, so held ports do not make them repeat.
        ephemeral replaces the ephemeral range of the kernel, for example "1024 60999", and unprivileged
        the first port that a process without privileges can bind.
        """
        env = dict(os.environ, TACTEST_PORT_BLOCK=str(worker), PYTEST_XDIST_WORKER_COUNT=str(self.WORKERS))
        if worker is None:
            for name in ("TACTEST_PORT_BLOCK", "PYTEST_XDIST_WORKER", "PYTEST_XDIST_WORKER_COUNT"):
                env.pop(name, None)
        with tempfile.TemporaryDirectory() as tmp:
            code = "from tactest import daemon\n"
            for name, value in (("EPHEMERAL", ephemeral), ("UNPRIVILEGED", unprivileged)):
                if value:
                    with open(os.path.join(tmp, name), "w") as f:
                        f.write(value + "\n")
                    code += "daemon.%s = %r\n" % (name, f.name)
            code += ("count = min(%d, max(1, len(daemon.port_block()) // 4))\n"
                     "print(*[get('127.0.0.1') for get in (daemon.free_port, daemon.free_udp_port) for _ in range(count)])"
                     % self.COUNT)
            out = subprocess.run([sys.executable, "-c", code], cwd=os.path.dirname(os.path.abspath(__file__)), env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, text=True,
                                 timeout=60).stdout
        ports = [int(port) for port in out.split()]
        self.assertTrue(ports, "port block %s gave no ports" % worker)
        return ports

    def assert_outside(self, ephemeral):
        first, last = sorted(map(int, ephemeral.split()))
        for worker in (*range(self.WORKERS), None):     # None: a run without xdist
            inside = [port for port in self.ports_of(worker, ephemeral) if first <= port <= last]
            self.assertEqual(inside, [], "block %s: ports in the ephemeral range %d-%d" % (worker, first, last))

    @unittest.skipUnless(daemon.ephemeral_range(), "the kernel does not tell its ephemeral range")
    def test_outside_the_ephemeral_range(self):
        self.assert_outside("%d %d" % daemon.ephemeral_range())

    SYSCTL = """#!/bin/sh
printf "%s " "$@" > "$0.args"
[ "$2" = net.inet.ip.portrange.first ] || [ "$2" = net.inet.ip.portfirst ] || exit 1
printf '%s\\n%s\\n' 10000 65535
"""

    def sysctl_range(self, platform, script=SYSCTL):
        """ephemeral_range() and the arguments of sysctl, with no EPHEMERAL file and a fake sysctl."""
        with tempfile.TemporaryDirectory() as tmp:
            sysctl = os.path.join(tmp, "sysctl")
            with open(sysctl, "w") as f:
                f.write(script)
            os.chmod(sysctl, 0o755)
            with mock.patch.object(daemon, "EPHEMERAL", os.path.join(tmp, "none")), \
                    mock.patch.object(sys, "platform", platform), \
                    mock.patch.dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"]):
                found = daemon.ephemeral_range()
            with contextlib.suppress(FileNotFoundError), open(sysctl + ".args") as f:
                return found, f.read().split()
            return found, None

    def test_ephemeral_range_from_sysctl(self):
        """Off Linux, the range comes from sysctl: net.inet.ip.portrange on FreeBSD and macOS, portfirst on OpenBSD."""
        for platform, names in (("freebsd14", ["net.inet.ip.portrange.first", "net.inet.ip.portrange.last"]),
                                ("darwin", ["net.inet.ip.portrange.first", "net.inet.ip.portrange.last"]),
                                ("openbsd7", ["net.inet.ip.portfirst", "net.inet.ip.portlast"])):
            with self.subTest(platform=platform):
                self.assertEqual(self.sysctl_range(platform), ((10000, 65535), ["-n"] + names))

    def test_ephemeral_range_without_sysctl(self):
        """When sysctl fails, or the system has no known sysctl names, port_block() uses FALLBACK_PORTS."""
        self.assertEqual(self.sysctl_range("freebsd14", "#!/bin/sh\nexit 1\n")[0], None)
        self.assertEqual(self.sysctl_range("sunos5"), (None, None))

    def test_ephemeral_range_from_1024(self):
        """With no ports below the ephemeral range, the tests take the ports above it."""
        self.assert_outside("1024 60999")

    def test_reversed_ephemeral_range(self):
        """FreeBSD keeps a first port above the last port, and takes the ports between the two."""
        self.assert_outside("60000 10000")

    def test_no_privileged_ports(self):
        """The tests run without privileges too, so they take no port that only a privileged process can bind."""
        for worker in range(self.WORKERS):
            low = [port for port in self.ports_of(worker, "32768 60999", "32768") if port < 32768]
            self.assertEqual(low, [], "gw%d: privileged ports" % worker)

    def test_no_ports_outside_the_ephemeral_range(self):
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.ports_of(None, "1024 65535")
        self.assertIn("DaemonError", raised.exception.stderr)

    def test_no_port_65535(self):
        """No block has port 65535: ldap3 refuses it, so a slapd there fails each login through the Python back-end."""
        with tempfile.NamedTemporaryFile("w") as ephemeral, tempfile.NamedTemporaryFile("w") as unprivileged:
            ephemeral.write("32768 60999\n")
            unprivileged.write("1024\n")
            ephemeral.flush()
            unprivileged.flush()
            for worker in (*range(self.WORKERS), None):
                env = {"TACTEST_PORT_BLOCK": str(worker), "PYTEST_XDIST_WORKER_COUNT": str(self.WORKERS)}
                with self.subTest(worker=worker), mock.patch.object(daemon, "EPHEMERAL", ephemeral.name), \
                        mock.patch.object(daemon, "UNPRIVILEGED", unprivileged.name), mock.patch.dict(os.environ, env):
                    if worker is None:
                        os.environ.pop("TACTEST_PORT_BLOCK")
                        os.environ.pop("PYTEST_XDIST_WORKER", None)
                    self.assertNotIn(65535, daemon.port_block())

    def test_workers_get_disjoint_ports(self):
        self.assert_disjoint()

    def test_workers_get_disjoint_ports_of_a_small_range(self):
        """176 ports above the ephemeral range give each of the 4 workers 44 ports."""
        self.assert_disjoint("1024 65358")

    def test_workers_get_disjoint_ports_of_a_tiny_range(self):
        """8 ports above the ephemeral range give each of the 4 workers 2 ports, and each worker samples both."""
        self.assert_disjoint("1024 65526")

    def assert_disjoint(self, ephemeral=None):
        seen = {}
        for worker in range(self.WORKERS):
            ports = self.ports_of(worker, ephemeral)
            for sample in (ports[:len(ports) // 2], ports[len(ports) // 2:]):    # TCP, UDP
                self.assertEqual(len(set(sample)), len(sample), "gw%d gave a port twice: %s" % (worker, sample))
            for port in ports:
                self.assertEqual(seen.setdefault(port, worker), worker, "gw%d and gw%d got port %d"
                                 % (seen[port], worker, port))

    CRASH = """import os
import time

from tactest.daemon import free_port

open("collected-" + os.environ["PYTEST_XDIST_WORKER"], "w").close()


def test_crash():
    worker = os.environ["PYTEST_XDIST_WORKER"]
    if worker == "gw1":
        os._exit(1)
    deadline = time.monotonic() + 60
    while worker == "gw0" and not os.path.exists("collected-gw2") and time.monotonic() < deadline:
        time.sleep(0.1)     # gw0 lives until the replacement of gw1 has its port block


def test_port():
    free_port("127.0.0.1")
    with open(os.environ["PYTEST_XDIST_WORKER"], "w") as f:
        f.write(os.environ["TACTEST_PORT_BLOCK"])
"""

    def test_replacement_worker_gets_ports(self):
        """xdist replaces crashed gw1 with gw2: gw2 gets the port block of gw1, not the block of gw0, which still runs."""
        here = os.path.dirname(os.path.abspath(__file__))
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "test_crash.py"), "w") as f:
                f.write(self.CRASH)
            env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (here, os.environ.get("PYTHONPATH")))))
            for name in ("PYTEST_ADDOPTS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"):    # -k deselects, no autoload drops xdist
                env.pop(name, None)
            subprocess.run([sys.executable, "-m", "pytest", "-n", "2", "--dist", "each", "-p", "conftest",
                            "-p", "no:cacheprovider", "test_crash.py"], cwd=tmp, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            blocks = {}
            for worker in ("gw0", "gw1", "gw2"):
                with contextlib.suppress(FileNotFoundError), open(os.path.join(tmp, worker)) as f:
                    blocks[worker] = f.read()
        self.assertEqual(blocks, {"gw0": "0", "gw2": "1"})

    def test_held_port_is_skipped(self):
        for kind, get in ((socket.SOCK_STREAM, daemon.free_port), (socket.SOCK_DGRAM, daemon.free_udp_port)):
            with self.subTest(kind=kind.name), socket.socket(socket.AF_INET, kind) as held:
                held.bind(("127.0.0.1", get("127.0.0.1")))
                free = get("127.0.0.1")
                ports = daemon.PortAllocator([held.getsockname()[1], free])
                self.assertEqual([ports.take("127.0.0.1", kind) for _ in range(3)], [free] * 3)


@needs_udp_diag
class UdpSockets(unittest.TestCase):
    """daemon.udp_sockets() shows the UDP sockets of one port, also while other UDP sockets of the host close."""

    CHURN = """import socket, time
end = time.monotonic() + %f
while time.monotonic() < end:
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(200)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    for s in socks:
        s.close()
"""

    @staticmethod
    def share_port(s):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if not LINUX:   # the BSDs share a UDP port only between SO_REUSEPORT sockets, as spawnd sets them
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)

    def test_remote_and_receive_queue(self):
        for address in ("127.0.0.1", "::1") if daemon.ipv6_available() else ("127.0.0.1",):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with self.subTest(address=address), socket.socket(family, socket.SOCK_DGRAM) as listener, \
                    socket.socket(family, socket.SOCK_DGRAM) as client:
                self.share_port(listener)
                listener.bind((address, 0))
                port = listener.getsockname()[1]
                client.bind((address, 0))
                client.sendto(b"x", (address, port))
                with socket.socket(family, socket.SOCK_DGRAM) as reply:
                    self.share_port(reply)
                    reply.bind((address, port))
                    reply.connect(client.getsockname()[:2])
                    found = sorted(daemon.udp_sockets(address, port), key=lambda s: s[0] is not None)
                self.assertEqual([remote for remote, _ in found], [None, client.getsockname()[:2]])
                self.assertGreater(found[0][1], 0, "the datagram waits on the listener")
                self.assertEqual(found[1][1], 0)

    def test_each_spelling_of_the_address(self):
        if not daemon.ipv6_available():
            self.skipTest("no IPv6")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as listener:
            listener.bind(("::1", 0))
            self.assertEqual(daemon.udp_sockets("0:0:0:0:0:0:0:1", listener.getsockname()[1]), [(None, 0)])

    @unittest.skipUnless(LINUX, "sock_diag")
    def test_error_of_the_dump(self):
        """The kernel reports a protocol without sock_diag in NLMSG_DONE, as for UDP without CONFIG_INET_UDP_DIAG."""
        with self.assertRaises(OSError) as e:
            daemon.sock_diag("127.0.0.1", 1, 253)    # 253: RFC 3692 experiment, no sock_diag handler
        self.assertEqual(e.exception.errno, errno.ENOENT)

    @unittest.skipUnless(LINUX, "sock_diag")
    def test_missing_protocol(self):
        self.assertIsNone(daemon.sock_diag_missing(socket.IPPROTO_UDP))
        self.assertIn("protocol 253", daemon.sock_diag_missing(253))

    def bind_one_port(self, count):
        """count sockets on one port of 127.0.0.1, closed at cleanup."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < count + 100:
            if hard != resource.RLIM_INFINITY and hard < count + 100:
                self.skipTest("open file limit %d" % hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (count + 100, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        socks, port = [], 0
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(s.close)
            self.share_port(s)
            s.bind(("127.0.0.1", port))
            port = s.getsockname()[1]
            socks.append(s)
        return socks

    def test_port_with_many_sockets(self):
        """The sockets of one port fill more than one sock_diag message on Linux."""
        count = 200
        port = self.bind_one_port(count)[0].getsockname()[1]
        self.assertEqual(daemon.udp_sockets("127.0.0.1", port), [(None, 0)] * count)

    def test_receive_queue_that_changes(self):
        """Datagrams that arrive and are read between two dumps change only the receive queue, not the sockets."""
        for count in (1, 200):
            with self.subTest(count=count), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                socks = self.bind_one_port(count)
                port = socks[0].getsockname()[1]
                client.sendto(b"x", ("127.0.0.1", port))
                receiver = next(s for s in socks if s in select.select(socks, [], [], 5.0)[0])
                receiver.setblocking(False)
                stop = threading.Event()

                def flow():
                    while not stop.is_set():
                        for _ in range(8):
                            client.sendto(b"x", ("127.0.0.1", port))
                        with contextlib.suppress(BlockingIOError):
                            while True:
                                receiver.recv(1)
                thread = threading.Thread(target=flow)
                thread.start()
                try:
                    deadline = time.monotonic() + 0.5
                    while time.monotonic() < deadline:
                        found = daemon.udp_sockets("127.0.0.1", port)
                        self.assertEqual([remote for remote, _ in found], [None] * count)
                finally:
                    stop.set()
                    thread.join()

    def test_each_listener_while_other_sockets_close(self):
        """/proc/net/udp comes in parts: a socket that closes before the read position moves the rest, and a row is lost."""
        seconds = 1.5
        churn = [subprocess.Popen([sys.executable, "-c", self.CHURN % seconds]) for _ in range(4)]
        for p in churn:
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
        listeners = []
        for _ in range(8):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(s.close)
            s.bind(("127.0.0.1", 0))
            listeners.append(s.getsockname()[1])
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for port in listeners:
                self.assertEqual(daemon.udp_sockets("127.0.0.1", port), [(None, 0)], "port %d" % port)


@unittest.skipUnless(LINUX, "sock_diag")
class UdpDiagProbe(unittest.TestCase):
    """The probe for UDP sock_diag runs for the tests that list UDP sockets, and only for them."""

    DENIED = """import errno, socket, sys
class Denied(socket.socket):
    def __init__(self, family=-1, *args, **kw):
        if family == socket.AF_NETLINK:     # as in a sandbox without netlink
            raise PermissionError(errno.EPERM, "netlink denied")
        super().__init__(family, *args, **kw)
socket.socket = Denied
sys.path.insert(0, %r)
import tactest
"""

    FULL_PORT = """import socket, sys
socks = []
for _ in range(100):     # more than one sock_diag message
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 1))  # no local address: in a new namespace, lo is down
    socks.append(s)
sys.path.insert(0, %r)
from tactest import daemon
print(daemon.sock_diag_missing(socket.IPPROTO_UDP))
"""

    def test_import_without_netlink(self):
        p = subprocess.run([sys.executable, "-c", self.DENIED % daemon.TESTS], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=60, check=False)
        self.assertEqual(p.returncode, 0, p.stdout.decode("utf-8", "replace"))

    def test_skip_without_udp_diag(self):
        """needs_udp_diag skips a test method and a test class where the kernel has no UDP sock_diag."""
        ran = []

        class Method(unittest.TestCase):
            @needs_udp_diag
            def test(self):
                ran.append(self)

        @needs_udp_diag
        class Class(unittest.TestCase):
            def test(self):
                ran.append(self)

        no_handler = daemon.sock_diag_missing(253)  # the answer of the kernel for a protocol without a handler
        result = unittest.TestResult()
        with mock.patch.object(daemon, "sock_diag_missing", lambda protocol: no_handler):
            unittest.TestSuite([Method("test"), Class("test")]).run(result)
        self.assertEqual(ran, [])
        self.assertEqual([reason for _, reason in result.skipped],
                         ["%s: the kernel needs CONFIG_INET_UDP_DIAG" % no_handler] * 2)

    @unittest.skipUnless(shutil.which("unshare"), "no unshare(1)")
    def test_probe_of_a_full_port(self):
        """The sockets of the probed port can fill more than one sock_diag message."""
        unshare = ["unshare", "--user", "--net", "--map-root-user"]
        if subprocess.run(unshare + ["true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
                          check=False).returncode:
            self.skipTest("no user and network namespace here")
        p = subprocess.run(unshare + [sys.executable, "-c", self.FULL_PORT % daemon.TESTS], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(p.stdout.decode("utf-8", "replace"), "%s\n" % daemon.sock_diag_missing(socket.IPPROTO_UDP),
                         p.stderr.decode("utf-8", "replace"))


@needs_unix_diag
class UnixSockets(unittest.TestCase):
    """daemon.unix_socket() gives the peer and the receive queue of a Unix socket, as spawnd_queue() reads them."""

    def test_peer_and_receive_queue(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            ia, ib = os.fstat(a.fileno()).st_ino, os.fstat(b.fileno()).st_ino
            self.assertEqual(daemon.unix_socket(ib), (ia, 0))
            a.send(b"12345")
            self.assertEqual(daemon.unix_socket(ib), (ia, 5))
            self.assertEqual(daemon.unix_socket(ia), (ib, 0))

    def test_no_unix_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            self.assertIsNone(daemon.unix_socket(os.fstat(s.fileno()).st_ino))


@unittest.skipUnless(LINUX, "sock_diag")
class UnixDiagProbe(unittest.TestCase):
    """The tests that read Unix sockets through sock_diag skip where the kernel has no CONFIG_UNIX_DIAG."""

    def test_probe(self):
        """The probe gives a reason exactly where unix_socket() cannot find a live Unix socket."""
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with a, b:
            found = daemon.unix_socket(os.fstat(a.fileno()).st_ino) is not None
        self.assertEqual(daemon.unix_diag_missing() is None, found)

    def test_skip_without_unix_diag(self):
        result = unittest.TestResult()
        # without a unix_diag handler the kernel answers ENOENT for each inode: unix_socket() gives None
        with mock.patch.object(daemon, "unix_socket", lambda inode: None):
            unittest.TestSuite([UnixDiagProbe("test_probe"), UnixSockets("test_peer_and_receive_queue"),
                                test_process.DyingWorker("test_connection_while_the_free_worker_may_die")]).run(result)
        self.assertEqual(result.failures + result.errors, [])
        self.assertEqual([reason for _, reason in result.skipped],
                         ["the kernel has no sock_diag for Unix sockets: it needs CONFIG_UNIX_DIAG"] * 2)


class WchanProbe(unittest.TestCase):
    """The tests that read where a process waits skip where the kernel gives no function names."""

    @unittest.skipUnless(LINUX, "wchan() reads /proc")
    def test_skip_without_wchan(self):
        ran = []

        class Method(unittest.TestCase):
            @needs_wchan
            def test(self):
                ran.append(self)

        def no_file(pid):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", "/proc/%d/wchan" % pid)

        def denied(pid):
            raise PermissionError(errno.EACCES, "Permission denied", "/proc/%d/wchan" % pid)

        result = unittest.TestResult()
        # without CONFIG_KALLSYMS there is no wchan file; without access to the symbols, it gives "0"
        for fake in (no_file, lambda pid: "0", denied):
            with mock.patch.object(tactest, "wchan", fake):
                Method("test").run(result)
        self.assertEqual(ran, [])
        self.assertEqual([reason for _, reason in result.skipped],
                         ["no /proc/<pid>/wchan: the kernel needs CONFIG_KALLSYMS",
                          "/proc/<pid>/wchan gives no function names: no access to the kernel symbols",
                          "cannot read /proc/<pid>/wchan: Permission denied"])

    @unittest.skipUnless(LINUX, "wchan() reads /proc")
    def test_one_function_name_is_enough(self):
        """The probe child gives a name once and then runs again ("0"): the test runs."""
        ran = []

        class Method(unittest.TestCase):
            @needs_wchan
            def test(self):
                ran.append(self)

        names = iter(["0", "do_wait", "0"])
        result = unittest.TestResult()
        with mock.patch.object(tactest, "wchan", lambda pid: next(names, "0")):
            Method("test").run(result)
        self.assertEqual(result.skipped, [])
        self.assertEqual(len(ran), 1)


class Sanitizers(unittest.TestCase):
    """sanitizers(program) reads the binary of that program: a back-end can have other sanitizers than the daemon."""

    def test_each_program_has_its_own_sanitizers(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.mkdir(os.path.join(tmp, "sbin"))
        for name, data in (("tac_plus-ng", b"plain"), ("ldapmavis-mt", b"__asan_init")):
            path = os.path.join(tmp, "sbin", name)
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, 0o755)
        with mock.patch.dict(os.environ, TACTEST_PREFIX=tmp):
            self.assertEqual(sanitizers(), set())
            self.assertEqual(sanitizers("ldapmavis-mt"), {"address"})
class HarnessScans(unittest.TestCase):
    """The harness reads directives and features from text, not from comments."""

    def test_commented_out_single_process_is_ignored(self):
        cases = [
            ("# single process = yes", False),
            ("\t#single process = yes", False),
            ("\t# single process = yes\n\tlisten { port = 49 }", False),
            ("\t# single process = yes\n\t# single process = yes", False),
            ("\tsingle process = yes", True),
            ("single process=yes", True),
            ("\t# single process = yes\n\tsingle process = yes", True),
        ]
        for spawnd, expected in cases:
            with self.subTest(spawnd=spawnd):
                d = Daemon(spawnd=spawnd)
                self.addCleanup(d.remove)
                self.assertIs(d.single_process, expected)

    def test_single_process_parse_bool_forms_and_last_assignment(self):
        cases = [
            ("single process = true", True),
            ("single process = permit", True),
            ('single process = "yes"', True),
            ("single process = deny", False),
            ("single process = false", False),
            ("single process = yes\n\tsingle process = no", False),
            ("single process = no\n\tsingle process = true", True),
            ("single process = yes}", True),
            ("single process = yes\n\tlisten { port = 49 }", True),
        ]
        for spawnd, expected in cases:
            with self.subTest(spawnd=spawnd):
                d = Daemon(spawnd=spawnd)
                self.addCleanup(d.remove)
                self.assertIs(d.single_process, expected)

    def test_single_process_in_custom_template(self):
        """The flag is scanned from the rendered config, so a template counts too."""
        cases = [
            (config.BASE.replace("$spawnd", "$spawnd\n\tsingle process = yes"), True),
            (config.BASE.replace("$spawnd", "$spawnd\n\t# single process = yes"), False),
            (config.BASE, False),
        ]
        for template, expected in cases:
            with self.subTest(expected=expected):
                d = Daemon(template=template)
                self.addCleanup(d.remove)
                d.port = daemon.free_port(d.address)  # start() assigns the ports before write_config()
                self.assertIs(d.single_process, expected)

    def test_single_process_stop_uses_sigterm(self):
        """A single-process daemon exits through its SIGTERM handler, not SIGKILL."""
        d = Daemon(spawnd="single process = yes")
        self.addCleanup(d.remove)
        d.start()
        problems = d.stop(remove=False)
        self.assertEqual(problems, [])
        proc = d.proc
        assert proc is not None
        self.assertEqual(proc.returncode, 0,
                         "single process daemon was killed instead of exiting on SIGTERM")

    def test_libressl_counts_as_openssl(self):
        for out, expected in (
                ("tac_plus-ng version x/PCRE2/ARES 1.27.0/OpenSSL 3.0.13/CRYPTO",
                 {"pcre2", "openssl", "openssl3", "ares", "crypto"}),
                ("tac_plus-ng version x/PCRE2/LibreSSL 3.3.6/CRYPTO", {"pcre2", "openssl", "crypto"}),
                ("tac_plus-ng version x", set())):
            with self.subTest(out=out):
                self.assertEqual(features_from_output(out), expected)


def eku_from_x509_text(text):
    """The value of the "X509v3 Extended Key Usage" section of "openssl x509 -text", or "".

    OpenSSL and LibreSSL print an extension as a header line followed by
    its value on more-indented lines, so the section ends at the next
    header or at a line indented no deeper. The value text can also occur
    in another extension: read the section, not the whole dump.
    """
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith("X509v3 Extended Key Usage:"):
            indent = len(line) - len(line.lstrip())
            values = []
            for value in lines[i + 1:]:
                if not value.strip():
                    continue
                if len(value) - len(value.lstrip()) <= indent:
                    break
                values.append(value.strip())
            # OpenSSL puts several values on one line; LibreSSL puts each on its own line.
            return ", ".join(values)
    return ""


class EkuSection(unittest.TestCase):
    """eku_from_x509_text() reads the section of the -text output of OpenSSL and LibreSSL."""

    def test_eku_sections(self):
        cases = [
            # OpenSSL 3.0: one value, then the next extension
            ("OpenSSL", "        X509v3 extensions:\n"
                        "            X509v3 Basic Constraints: \n"
                        "                CA:FALSE\n"
                        "            X509v3 Extended Key Usage: \n"
                        "                TLS Web Client Authentication\n"
                        "            X509v3 Authority Key Identifier: \n"
                        "                AA:BB:CC\n",
             "TLS Web Client Authentication"),
            # LibreSSL: no trailing space after the colon, the same indented value
            ("LibreSSL", "        X509v3 extensions:\n"
                         "            X509v3 Key Usage: \n"
                         "                Digital Signature\n"
                         "            X509v3 Extended Key Usage:\n"
                         "                TLS Web Server Authentication\n",
             "TLS Web Server Authentication"),
            # LibreSSL prints several values on separate lines
            ("LibreSSL two values", "            X509v3 Extended Key Usage:\n"
                                    "                TLS Web Server Authentication\n"
                                    "                TLS Web Client Authentication\n",
             "TLS Web Server Authentication, TLS Web Client Authentication"),
            # two values on one line, as both print them
            ("two values", "            X509v3 Extended Key Usage: \n"
                           "                TLS Web Server Authentication, TLS Web Client Authentication\n",
             "TLS Web Server Authentication, TLS Web Client Authentication"),
            # the value in another extension must not count
            ("decoy elsewhere", "            X509v3 Subject Alternative Name: \n"
                                "                DNS:TLS Web Server Authentication.example\n"
                                "            X509v3 Extended Key Usage: \n"
                                "                TLS Web Client Authentication\n",
             "TLS Web Client Authentication"),
            # no section: an empty result, also with the value elsewhere
            ("no section", "            X509v3 Basic Constraints: \n"
                           "                CA:FALSE\n"
                           "            1.2.3.4: \n"
                           "                TLS Web Server Authentication\n",
             ""),
        ]
        for name, text, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(eku_from_x509_text(text), expected)


class CaEku(unittest.TestCase):
    """CA.issue() tells an omitted eku from an explicit one, also on a server fixture."""

    def setUp(self):
        if not tls.openssl_available():
            self.skipTest("no openssl command to make certificates")
        self.ca = tls.CA("ca-eku")
        self.addCleanup(self.ca.remove)

    def eku(self, name, **kw):
        """The extendedKeyUsage of an issued certificate, from the \"X509v3 Extended Key Usage\" section of -text."""
        crt, _ = self.ca.issue(name, "/CN=" + name, **kw)
        p = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", crt],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout.decode("utf-8", "replace"))
        return eku_from_x509_text(p.stdout.decode("utf-8", "replace"))

    def test_explicit_client_auth_eku_on_a_server_fixture(self):
        self.assertEqual(self.eku("server-client-eku", server=True, eku="clientAuth"),
                         "TLS Web Client Authentication")

    def test_omitted_eku_on_a_server_fixture_is_server_auth(self):
        self.assertEqual(self.eku("server-default-eku", server=True), "TLS Web Server Authentication")

    def test_none_eku_omits_the_extension(self):
        self.assertEqual(self.eku("server-no-eku", server=True, eku=None), "")


class TestFiles(unittest.TestCase):
    """A worker reads its configuration when it starts, which can be after the test removed a file in it."""

    def test_no_daemon_starts_inside_a_temporary_directory(self):
        found = []
        for path in sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_*.py"))):
            with open(path) as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.With) and any(
                        isinstance(i.context_expr, ast.Call) and getattr(i.context_expr.func, "attr", "") == "TemporaryDirectory"
                        for i in node.items):
                    found += ["%s:%d" % (os.path.basename(path), call.lineno) for call in ast.walk(node)
                              if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "start_daemon"]
        self.assertEqual(found, [], "write the files of the daemon with self.scratch_file()")

    def test_tls_options_quote_with_a_function(self):
        found = []
        for path in sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_*.py"))):
            with open(path) as f:
                found += ["%s:%d" % (os.path.basename(path), n) for n in quoted_source_values(f.read())]
        self.assertEqual(found, [], "TLS_OPTIONS is source code: use repr() or perl_string() for a value in it")

    def test_quoted_source_values(self):
        for source, lines in (("{'TLS_OPTIONS': f\"cafile => '{ca}'\"}", [1]),
                              ("f(TLS_OPTIONS=f'ca_certs_file=\"{ca}\"')", [1]),
                              ("{'TLS_OPTIONS': f'cafile => {perl_string(ca)}, {names}'}", []),
                              ("{'OTHER': f\"x='{ca}'\"}", [])):
            with self.subTest(source=source):
                self.assertEqual(quoted_source_values(source), lines)


# the formats of FreeBSD sockstat.c formataddr() and OpenBSD fstat.c print_inet6_details()
SOCKSTAT = """root     tac_plus-n 1234  5  tcp4   127.0.0.1:49000       *:*
root     tac_plus-n 1234  6  tcp6   ::1:49000             *:*
root     sshd       99    3  tcp6   *:22                  *:*
"""
FSTAT = """USER     CMD          PID   FD MOUNT        INUM  MODE         R/W    SZ|DV
root     tac_plus-ng  1234    5* internet stream tcp 0x0 127.0.0.1:49000
root     tac_plus-ng  1234    6* internet6 stream tcp 0x0 [::1]:49000
root     tac_plus-ng  1234    7* internet stream tcp 0x0 127.0.0.1:49000 <-- 127.0.0.1:5555
root     tac_plus-ng  1234    8* internet dgram udp 127.0.0.1:1812
"""


# the format of FreeBSD netstat(1) "-an -W -p udp" (inet.c protopr()), written from the source, not captured
NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q Local Address                                 Foreign Address                               (state)
udp4       0      0 127.0.0.1.1812                                127.0.0.6.51234
udp4     300      0 127.0.0.1.1812                                *.*
udp4       0      0 127.0.0.2.1812                                *.*
udp4       0      0 127.0.0.1.18120                               *.*
udp6       0      0 ::1.1812                                      *.*
udp6       0      0 fe80::1%lo0.1812                              *.*
udp46      0      0 *.1812                                        *.*
"""


class BsdListeners(unittest.TestCase):
    """Off Linux, Daemon._listening() reads the TCP sockets of spawnd from sockstat (FreeBSD) or fstat (OpenBSD)."""

    @staticmethod
    def rows(text):
        return [line.split() for line in text.splitlines()]

    def test_endpoint(self):
        self.assertEqual(endpoint("127.0.0.1:49"), ("127.0.0.1", 49))
        self.assertEqual(endpoint("::1:49"), ("::1", 49))
        self.assertEqual(endpoint("[::1]:49"), ("::1", 49))

    def test_sockstat_ipv6_without_brackets(self):
        self.assertEqual(sockstat_listening(self.rows(SOCKSTAT), 1234), {("127.0.0.1", 49000), ("::1", 49000)})

    def test_fstat_without_connected_sockets(self):
        self.assertEqual(fstat_bound(self.rows(FSTAT)), {("127.0.0.1", 49000), ("::1", 49000)})

    def test_netstat_udp(self):
        """FreeBSD udp_sockets(): only the sockets bound to this address and port, any spelling of the address."""
        rows = self.rows(NETSTAT)
        self.assertEqual(daemon.netstat_udp(rows, "127.0.0.1", 1812), [(("127.0.0.6", 51234), 0), (None, 300)])
        self.assertEqual(daemon.netstat_udp(rows, "0:0:0:0:0:0:0:1", 1812), [(None, 0)])
        self.assertEqual(daemon.netstat_udp(rows, "fe80::1", 1812), [(None, 0)])
        self.assertEqual(daemon.netstat_udp(rows, "127.0.0.3", 1812), [])


class ScratchFiles(unittest.TestCase):
    """A failed test keeps its scratch files, also when run() makes its own result."""

    def test_run_without_a_result_keeps_the_files_of_a_failed_test(self):
        paths = []

        class Failing(DaemonTestCase):
            CONFIG = None

            def test_fails(self):
                paths.append(self.scratch_file("hosts", "127.0.0.9 nas\n"))
                self.fail("on purpose")

        with contextlib.redirect_stderr(io.StringIO()):
            out = Failing("test_fails").run()
        self.addCleanup(shutil.rmtree, os.path.dirname(paths[0]), True)
        self.assertEqual(len(out.failures), 1)
        self.assertTrue(os.path.exists(paths[0]), "run() removed the files of a failed test")


    def test_pytest_keeps_only_the_failed_tests_scratch_files(self):
        cases = """\
from tactest import DaemonTestCase

class ScratchProbe(DaemonTestCase):
    CONFIG = None

    def test_fail(self):
        self.scratch_file("failed", "failure")
        self.fail("intentional failure")

    def test_subtest(self):
        self.scratch_file("subtest", "subtest failure")
        with self.subTest(case="failing subtest"):
            self.fail("intentional subtest failure")

    def test_pass(self):
        self.scratch_file("passed", "success")
        with self.subTest(case="passing subtest"):
            self.assertTrue(True)
"""
        with tempfile.TemporaryDirectory() as tmp:
            module = os.path.join(tmp, "test_scratch_probe.py")
            with open(module, "w") as f:
                f.write(cases)
            env = dict(os.environ, TACTEST_WORKDIR=tmp, TACTEST_KEEP="", PYTEST_ADDOPTS="")
            proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", module],
                                  cwd=os.path.dirname(__file__), env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("intentional failure", proc.stdout)
            self.assertIn("intentional subtest failure", proc.stdout)
            self.assertEqual(sorted(os.path.basename(path) for path in glob.glob(os.path.join(tmp, "tactest-*", "*"))),
                             ["failed", "subtest"], proc.stdout)


class NamespaceCollection(unittest.TestCase):
    def collect(self, module, expression):
        runner = os.path.join(os.path.dirname(__file__), "run-tests")
        with tempfile.TemporaryDirectory() as workdir:
            env = dict(os.environ, TACTEST_PREFIX=daemon.prefix(), TACTEST_WORKDIR=workdir, PYTEST_ADDOPTS="")
            return subprocess.run([runner, module, "-k", expression, "--collect-only", "-qq"],
                                  env=env, capture_output=True, text=True, timeout=30, check=False)

    def test_selecting_a_namespace_runner_by_its_name(self):
        for module, name in (("test_pammavis.py", "test_pam_tests_in_a_mount_namespace"),
                             ("test_vrf.py", "test_vrf_tests_in_a_network_namespace")):
            with self.subTest(module=module):
                proc = self.collect(module, name)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                nodes = [line for line in proc.stdout.splitlines() if "::" in line]
                self.assertEqual(nodes, [f"{module}::Namespace::{name}"])

    def test_selecting_an_inner_case_collects_its_namespace_runner(self):
        proc = self.collect("test_vrf.py", "test_listener_binds_into_the_vrf_once_it_exists")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        nodes = [line for line in proc.stdout.splitlines() if "::" in line]
        self.assertEqual(nodes, ["test_vrf.py::Namespace::test_vrf_tests_in_a_network_namespace"])

    def test_excluding_all_inner_cases_leaves_no_namespace_runner(self):
        proc = self.collect("test_pammavis.py", "not ascii and not pap")
        self.assertEqual(proc.returncode, 5, proc.stdout + proc.stderr)
        self.assertNotIn("::Namespace::", proc.stdout)


class SambaDcStart(unittest.TestCase):
    """samba-dc/start, its README commands and its CI steps, with stand-ins for docker and openssl."""

    here = os.path.dirname(os.path.abspath(__file__))
    # the DC is up at once on port 1636; each call of docker is logged
    DOCKER = 'echo "$*" >> "$TACTEST_DOCKER_LOG"; case $1 in port) echo 127.0.0.1:1636;; cp) : > "$3";; inspect) echo true;; esac'
    OPENSSL = "case $1 in rand) echo 0123456789abcdef01234567;; esac"
    # without the deadline: the tests do not need timeout(1) on the host
    TIMEOUT = 'while [ "${1#-}" != "$1" ]; do case $1 in -k|-s) shift;; esac; shift; done; shift; exec "$@"'
    RUN_TESTS = 'printf "%s\\n" "$TACTEST_SAMBA_DC" "$TACTEST_SAMBA_CA"'

    def checkout(self, tmp, name, docker=DOCKER, openssl=OPENSSL, timeout=TIMEOUT, run_tests=RUN_TESTS):
        """A checkout <tmp>/<name> with samba-dc/start and a run-tests that prints two settings; returns its run().

        timeout=None: the timeout(1) of the host.
        """
        top = os.path.join(tmp, name)
        tests = os.path.join(top, "tac_plus-ng", "tests")
        os.makedirs(os.path.join(tests, "samba-dc"))
        shutil.copy(os.path.join(self.here, "samba-dc", "start"), os.path.join(tests, "samba-dc"))
        bin_dir = os.path.join(top, "bin")
        os.mkdir(bin_dir)
        stubs = [(os.path.join(bin_dir, "docker"), docker), (os.path.join(bin_dir, "openssl"), openssl),
                 (os.path.join(tests, "run-tests"), run_tests)]
        if timeout is not None:
            stubs.append((os.path.join(bin_dir, "timeout"), timeout))
        for path, body in stubs:
            with open(path, "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(path, 0o755)
        # the settings of a DC of the caller must not reach the commands
        env = dict({k: v for k, v in os.environ.items() if not k.startswith("TACTEST_SAMBA_")},
                   PATH=bin_dir + os.pathsep + os.environ["PATH"],
                   TACTEST_DOCKER_LOG=os.path.join(top, "docker.log"))

        def run(script, timeout=60):
            return subprocess.run(["sh", "-c", script], cwd=top, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, timeout=timeout, check=False)
        return top, run

    def readme_commands(self):
        with open(os.path.join(self.here, "README")) as f:
            blocks = [b for b in f.read().split("\n\n") if "tac_plus-ng/tests/samba-dc/start" in b]
        self.assertEqual(len(blocks), 1, "the README has no single command block for samba-dc/start")
        return "\n".join(line.strip() for line in blocks[0].splitlines())

    def test_readme_import_keeps_the_path(self):
        """A blank and a backslash in the checkout path: the echo of dash would make a tab of "\\t"."""
        for name in ("ad tests", "ad\\tests"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                top, run = self.checkout(tmp, name)
                p = run(self.readme_commands())
                self.assertEqual(p.stdout.splitlines(),
                                 ["ldaps://127.0.0.1:1636", os.path.join(top, "build", "samba-dc", "ca.pem")], p.stderr)

    def test_readme_commands_keep_the_settings_out_of_the_shell(self):
        """The README commands remove the container also when the tests fail, and exit with the status of the tests."""
        with tempfile.TemporaryDirectory() as tmp:
            top, run = self.checkout(tmp, "ad", run_tests="exit 7")
            p = run(self.readme_commands() + '\nrc=$?; echo "DC=${TACTEST_SAMBA_DC-unset}"; exit $rc')
            self.assertEqual((p.returncode, p.stdout), (7, "DC=unset\n"), p.stderr)
            with open(os.path.join(top, "docker.log")) as f:
                log = f.read().splitlines()
            self.assertEqual([line.split()[0] for line in log if line.split()[0] in ("run", "rm")], ["rm", "run", "rm"])

    def test_readme_commands_stop_when_start_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, run = self.checkout(tmp, "ad", docker="exit 1")
            p = run(self.readme_commands())
            self.assertEqual(p.stdout, "", "run-tests ran without a DC, so the AD tests skip and the run can pass")

    def test_each_checkout_has_its_own_container(self):
        names = []
        with tempfile.TemporaryDirectory() as tmp:
            for checkout in ("a", "b"):
                top, run = self.checkout(tmp, checkout)
                p = run("tac_plus-ng/tests/samba-dc/start")
                self.assertEqual(p.returncode, 0, p.stderr)
                name = dict(line.split("=", 1) for line in p.stdout.splitlines())["TACTEST_SAMBA_CONTAINER"]
                with open(os.path.join(top, "docker.log")) as f:
                    log = f.read().splitlines()
                self.assertIn("rm -f " + name, log)
                self.assertEqual([line for line in log if line.startswith("rm ")], ["rm -f " + name])
                names.append(name)
        self.assertNotEqual(names[0], names[1], "a start in one checkout removes the DC of the other")

    @unittest.skipUnless(shutil.which("timeout"), "no timeout(1)")
    def test_tls_probe_has_a_deadline(self):
        """A DC that accepts but does not answer the TLS handshake: start gives up, prints the logs, removes the DC."""
        docker = self.DOCKER.replace("inspect) echo true", "inspect) echo false")
        openssl = "case $1 in rand) echo 0123456789abcdef01234567;; s_client) exec sleep 120;; esac"
        with tempfile.TemporaryDirectory() as tmp:
            top, run = self.checkout(tmp, "ad", docker=docker, openssl=openssl, timeout=None)
            try:
                p = run("tac_plus-ng/tests/samba-dc/start", timeout=30)
            except subprocess.TimeoutExpired:
                self.fail("start waits for the TLS handshake without a deadline")
            self.assertEqual(p.returncode, 1)
            self.assertIn("the DC does not answer", p.stderr)
            with open(os.path.join(top, "docker.log")) as f:
                log = [line.split() for line in f.read().splitlines()]
            name = next(words[words.index("--name") + 1] for words in log if words[0] == "run")
            self.assertEqual([words for words in log if words[0] in ("run", "rm")][-1], ["rm", "-f", name],
                             "a failed start leaves its container")

    def workflow_steps(self):
        """The command of the start step and of the "wait for the DC" step of each job of the CI workflow."""
        with open(os.path.join(self.here, "..", "..", ".github", "workflows", "tac_plus-ng.yml")) as f:
            lines = f.read().splitlines()
        start = [line.split("- run: ", 1)[1] for line in lines if "samba-dc/start > build/samba-dc.env" in line]
        wait = [lines[i + 1].split("run: ", 1)[1] for i, line in enumerate(lines) if line.strip() == "- name: wait for the DC"]
        self.assertEqual(len(start), len(wait))
        self.assertTrue(start)
        return start, wait

    def test_ci_has_one_deadline_for_the_dc(self):
        """timeout around start is the only deadline: the wait step then always gets the status and prints the log."""
        start, wait = self.workflow_steps()
        for line in start:
            self.assertRegex(line, r"\(set \+e; timeout( -k \d+)? \d+ tac_plus-ng/tests/samba-dc/start ")
        for line in wait:
            with self.subTest(line=line):
                self.assertNotIn("timeout", line, "the wait step can stop before start, and then without the log")
                for rc, env in (("124", ""), ("0", "TACTEST_SAMBA_DC=x\n")):
                    with tempfile.TemporaryDirectory() as tmp:
                        _, run = self.checkout(tmp, "ci")
                        build = os.path.join(tmp, "ci", "build")
                        os.mkdir(build)
                        for name, text in (("samba-dc.rc", rc + "\n"), ("samba-dc.log", "the log\n"),
                                           ("samba-dc.env", "TACTEST_SAMBA_DC=x\n"), ("github.env", "")):
                            with open(os.path.join(build, name), "w") as f:
                                f.write(text)
                        # -e: a run step of GitHub Actions stops at the first failed command
                        p = run(f"GITHUB_ENV=build/github.env sh -e -c {shlex.quote(line)}")
                        self.assertEqual((p.returncode == 0, p.stdout.startswith("the log\n")), (rc == "0", True), p)
                        with open(os.path.join(build, "github.env")) as f:
                            self.assertEqual(f.read(), env)

    def test_ci_publishes_the_dc_status_in_one_step(self):
        """The wait step must never read an empty samba-dc.rc: the status goes to another file, then mv."""
        start, _ = self.workflow_steps()
        for line in start:
            with self.subTest(line=line):
                self.assertRegex(line, r"echo \$\? > (build/samba-dc\.rc\.\w+); mv \1 build/samba-dc\.rc\)")
                with tempfile.TemporaryDirectory() as tmp:
                    _, run = self.checkout(tmp, "ci", docker="exit 3")
                    run(line.rstrip("&").rstrip())
                    self.assertEqual(sorted(os.listdir(os.path.join(tmp, "ci", "build"))),
                                     ["samba-dc", "samba-dc.env", "samba-dc.log", "samba-dc.rc"])
                    with open(os.path.join(tmp, "ci", "build", "samba-dc.rc")) as f:
                        self.assertEqual(f.read(), "3\n")

if __name__ == "__main__":
    unittest.main()
