"""A client that does not read its replies: past the limit of queued replies the daemon drops the connection.

The daemon finds the full queue while it still handles a request, so it must not free the connection there.
A crash is invisible to the client (spawnd starts a new worker); the crash detectors that run after every
test (tactest/detect.py) find it.
"""

import os
import socket
import struct
import time

from tactest import SOURCE, DaemonTestCase, needs_loopback_net, radius, tacacs

SECRET = "radsecret"
POLICY = """
	include = "%s"
	device radius-nas {
		address = 127.0.0.6
		key = tactest
		radius.key = %s
	}
	user alice {
		password login = clear alicepw
		password pap = login
	}
	ruleset {
		rule { script { permit } }
	}
""" % (os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg"), SECRET)
REQUESTS = 400          # far more than the queue limit
CLOSE_TIMEOUT = 10.0


class ReplyQueueLimit(DaemonTestCase):
    CONFIG = None

    def flood(self, packets, source=None):
        """Send the packets on one connection without a read, then read until the daemon closes it."""
        d = self.start_daemon(POLICY)
        s = socket.socket()
        # a small receive buffer: the replies stay in the queue of the daemon
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512)
        if source:
            s.bind((source, 0))
        s.settimeout(CLOSE_TIMEOUT)
        s.connect(d.addr)
        with s:
            try:
                for p in packets:
                    s.sendall(p)
            except ConnectionError:
                pass        # the daemon closed the connection before the last request
            deadline = time.monotonic() + CLOSE_TIMEOUT
            try:
                while s.recv(65536):
                    self.assertLess(time.monotonic(), deadline, "the daemon kept the connection open")
            except ConnectionError:
                pass
        # the worker still serves other clients
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")

    def test_authentication_errors_without_a_key(self):
        # a packet that no key decrypts gets an "Illegal packet" reply
        self.flood(b"\xc0\x01\x01\x00" + struct.pack("!I", 0x1000 + i) + b"\x00\x00\x00\x01\x00"
                   for i in range(REQUESTS))

    def test_delayed_authentication_failures(self):
        # a failed login delays its reply: the delayed queue fills without a write
        self.flood(tacacs.Packet.authen_start(user="alice", data=b"wrong", authen_type=tacacs.AUTHEN_TYPE_PAP,
                                              version=tacacs.VERSION_ONE, session_id=0x2000 + i).encode(self.KEY)
                   for i in range(REQUESTS))

    def test_authorization_replies(self):
        self.flood(tacacs.Packet.author_request("alice", ["service=shell", "cmd="], session_id=0x3000 + i)
                   .encode(self.KEY) for i in range(REQUESTS))

    def test_accounting_replies(self):
        self.flood(tacacs.Packet.acct_request("alice", ["service=shell", "task_id=%d" % i], session_id=0x4000 + i)
                   .encode(self.KEY) for i in range(REQUESTS))

    @needs_loopback_net
    def test_radius_over_tcp_replies(self):
        self.flood((radius.Packet(radius.ACCESS_REQUEST, identifier=i % 256,
                                  attributes=[(radius.USER_NAME, b"alice")])
                    .encode(SECRET, message_authenticator=True) for i in range(REQUESTS)), source="127.0.0.6")
