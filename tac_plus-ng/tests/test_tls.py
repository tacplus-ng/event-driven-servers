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


"""TACACS+ over TLS (RFC 9887), TLS 1.3 PSK, RADIUS over TLS and over DTLS.

The certificates come from a CA made for the test class (tactest.tls.CA,
the openssl command); nothing is kept in the tree. Skipped without the
openssl command or in a build without OpenSSL.
"""

import hashlib
import hmac
import os
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest

from tactest import LINUX, SOURCE, DaemonTestCase, cpu_seconds, features, needs_loopback_net, radius, tacacs, tls
from tactest.daemon import binary, parse_only

TACTEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tactest")

TLS_REALM = """
	tls cert-file = "%(server_crt)s"
	tls key-file = "%(server_key)s"
	tls ca-file = "%(ca)s"
"""

DEVICES = """
	device certnas.tactest {
		welcome banner = "certnas\\n"
	}
	device ipnas {
		address = 127.0.0.9
		key = ipkey
		tls.peer.cert.validation = none
	}
"""


def policy(devices=("certnas.tactest", "ipnas", "localhost")):
    """alice; shell authorization answers which device and transport the daemon saw, as tactest-* AV pairs."""
    lines = "".join("\t\t\t\tif (device.name == %s) set tactest-device = %s\n" % (d, d.split(".")[0])
                    for d in devices)
    return """
	user alice {
		password login = clear alicepw
		password pap = login
	}
	profile shell {
		script {
			if (service == shell) {
%s				if (conn.transport == tls) set tactest-transport = tls
				if (conn.transport == tcp) set tactest-transport = tcp
				permit
			}
		}
	}
	ruleset {
		rule { script { profile = shell permit } }
	}
""" % lines


POLICY = DEVICES + policy()


def need_tls():
    if not tls.openssl_available():
        raise unittest.SkipTest("no openssl command to make certificates")
    if "openssl" not in features():
        raise unittest.SkipTest("tac_plus-ng built without OpenSSL")


class TlsTestCase(DaemonTestCase):
    """A daemon with a CA of its own; CONFIG is formatted with the paths of its certificates.

    CLIENTS maps a name to the subject of its client certificate, or to
    (subject, subjectAltName), or to (subject, subjectAltName, aki) where
    aki is the authorityKeyIdentifier form (see tls.CA.issue). BODY =
    None: the tests start their own daemons (cls.paths for the
    certificates).
    """

    BODY = ""
    CLIENTS = {"certnas": "/CN=certnas.tactest", "nobody": "/CN=nobody.tactest"}

    @classmethod
    def setUpClass(cls):
        need_tls()
        cls.ca = tls.CA(cls.__name__ + "-ca")
        cls.certs = {}
        for name, spec in cls.CLIENTS.items():
            subject, san, aki = (spec, None, "keyid") if isinstance(spec, str) else (spec + ("keyid",))[:3]
            cls.certs[name] = cls.ca.issue(name, subject, san=san, aki=aki)
        cls.paths = dict(ca=cls.ca.cert, server_crt=cls.ca.server[0], server_key=cls.ca.server[1])
        cls.CONFIG = None if cls.BODY is None else cls.BODY % cls.paths
        try:
            super().setUpClass()
        except Exception:
            cls.ca.remove()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            if not cls._failed:
                cls.ca.remove()

    def context(self, client=None, **kw):
        return self.ca.context(self.certs[client] if client else None, **kw)

    def connect_tls(self, client="certnas", listener="tls", **kw):
        kw.setdefault("server_hostname", "localhost")
        kw.setdefault("timeout", 10.0)
        return self.connect(listener=listener, tls=self.context(client), **kw)

    def assertRefused(self, connect, login=lambda c: c.pap("alice", "alicepw")):
        """The handshake or the first request fails; how depends on when the daemon gives up.

        A TLS 1.3 server checks the client certificate after the client's
        handshake already finished, so the refusal may show up only when
        the first request is sent or its reply read.
        """
        with self.assertRaises((tacacs.Closed, ssl.SSLError, ConnectionError)):
            login(connect())

    def assertProtocolVersionRefused(self, connect):
        """The daemon answers the ClientHello with a protocol_version alert, not some other failure."""
        with self.assertRaises(ssl.SSLError) as cm:
            connect()
        self.assertEqual(cm.exception.reason, "TLSV1_ALERT_PROTOCOL_VERSION", cm.exception)

    def device_and_transport(self, conn):
        r = conn.author("alice", ["service=shell", "cmd="])
        self.assertTrue(r.ok, r)
        return dict(a.split("=", 1) for a in r.args if a.startswith("tactest-"))

    def assertDatagramsKeepTheConnection(self, body, datagrams):
        """users_inc() at "last-recently-used limit" evicts the oldest context; a dropped datagram must not."""
        d = self.start_daemon(body + "\tlast-recently-used limit = 1\n", udp=True, listen=self.LISTEN)
        for name, datagram in datagrams:
            with self.subTest(name):
                c = self.connect(daemon=d)
                c.pap("alice", "alicepw")   # the answer shows that the worker has the connection
                self.radius("radsecret", daemon=d, listener="dtls", source="127.0.0.9").send_raw(datagram)
                self.assertFalse(c.closed(timeout=2.0), "the datagram evicted the TACACS+ connection")


class TacacsOverTls(TlsTestCase):
    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + POLICY

    def test_pap_over_tls(self):
        c = self.connect_tls()
        self.assertEqual(c.sock.version(), "TLSv1.3")
        self.assertTrue(c.pap("alice", "alicepw").ok)
        self.assertEqual(c.pap("alice", "wrong").status_name, "FAIL")

    def test_ascii_login_over_tls(self):
        self.assertEqual(self.connect_tls().ascii_login("alice", "alicepw").statuses, ["GETPASS", "PASS"])

    def test_device_by_certificate_name(self):
        """The common name of the client certificate selects the device, not the address."""
        self.assertEqual(self.device_and_transport(self.connect_tls()),
                         {"tactest-device": "certnas", "tactest-transport": "tls"})

    @needs_loopback_net
    def test_device_by_address_without_client_certificate(self):
        """Only where the device of the address doesn't ask for one (tls.peer.cert.validation = none)."""
        self.assertEqual(self.device_and_transport(self.connect_tls(client=None, source="127.0.0.9")),
                         {"tactest-device": "ipnas", "tactest-transport": "tls"})

    def test_no_client_certificate_is_refused_by_default(self):
        self.assertRefused(lambda: self.connect_tls(client=None))

    @needs_loopback_net
    def test_unknown_certificate_name_falls_back_to_the_address(self):
        self.assertEqual(self.device_and_transport(self.connect_tls(client="nobody", source="127.0.0.9")),
                         {"tactest-device": "ipnas", "tactest-transport": "tls"})

    def test_untrusted_client_certificate_is_refused(self):
        other = tls.CA("other-ca")
        self.addCleanup(other.remove)
        ctx = self.ca.context(other.issue("certnas", "/CN=certnas.tactest"))
        self.assertRefused(lambda: self.connect(listener="tls", tls=ctx, server_hostname="localhost", timeout=10.0))

    def test_tls12_is_refused(self):
        """RFC 9887 requires TLS 1.3: a listener without aaa.protocol refuses a TLS 1.2 handshake."""
        self.assertProtocolVersionRefused(lambda: self.connect(
            listener="tls", tls=self.context("certnas", minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2),
            server_hostname="localhost", timeout=10.0))

    def test_obfuscated_packet_over_tls_is_refused(self):
        """RFC 9887: no obfuscation over TLS; a packet without TAC_PLUS_UNENCRYPTED_FLAG gets ERROR, then the close."""
        c = self.connect_tls()
        pkt = tacacs.Packet.authen_start(user="alice", data="alicepw", authen_type=tacacs.AUTHEN_TYPE_PAP,
                                         version=tacacs.VERSION_ONE)
        c.send_raw(pkt.encode("tactest"))
        r = tacacs.AuthenReply(c.recv())
        self.assertEqual((r.status_name, r.server_msg), ("ERROR", "Peers MUST NOT use Obfuscation with TLS."), r)
        self.assertTrue(c.closed(), "the connection stays open")

    def test_plain_tacacs_on_a_tls_listener_is_refused(self):
        c = self.connect(listener="tls", timeout=2.0)
        with self.assertRaises((tacacs.Closed, TimeoutError)):
            c.pap("alice", "alicepw")

    def test_plain_listener_still_plain(self):
        self.assertEqual(self.device_and_transport(self.connect()),
                         {"tactest-device": "localhost", "tactest-transport": "tcp"})


@needs_loopback_net
class PeerCertSan(TlsTestCase):
    """The subjectAltNames of a client certificate select the device; a DNS name in there crashed the worker.

    accept_control_tls() keeps the DNS names of the certificate in an
    array of pointers, but allocated it with one byte per name: the first
    DNS name looked at wrote 8 bytes into a 2-byte block. On musl (Alpine)
    the worker died with SIGSEGV when that memory was freed, on glibc the
    heap was quietly damaged; AddressSanitizer reports it at once. Found
    with Cisco IOS-XR and a certificate from an EST server: DNS name
    first, then the IP address of the device. An IP address SAN that
    comes first selects the device before any DNS name is looked at, so
    the order matters.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + """
	device xr {
		address = 127.0.0.65
		key = xrkey
	}
	device dnsnas.tactest {
	}
""" + policy(("xr", "dnsnas.tactest", "localhost"))
    CLIENTS = {
        # the shape from the field: CN first, then serialNumber; DNS name, then the address
        "dns_then_ip": ("/CN=xr.tactest.invalid/serialNumber=e3d752c5",
                        "DNS:xr.tactest.invalid, IP:127.0.0.65"),
        "dns_names": ("/CN=other.tactest.invalid", "DNS:a.tactest.invalid, DNS:b.tactest.invalid, "
                      "DNS:c.tactest.invalid, DNS:d.tactest.invalid, DNS:dnsnas.tactest"),
        "ip_then_dns": ("/CN=xr.tactest.invalid", "IP:127.0.0.65, DNS:xr.tactest.invalid"),
        "ip_twice": ("/serialNumber=e3d752c5/CN=xr.tactest.invalid", "IP:127.0.0.65, IP:127.0.0.65"),
    }

    def device(self, client, source="127.0.0.65", single_connect=False):
        c = self.connect_tls(client, source=source, single_connect=single_connect)
        self.assertTrue(c.pap("alice", "alicepw").ok)
        return self.device_and_transport(c)["tactest-device"]

    def test_dns_san_before_ip_san(self):
        self.assertEqual(self.device("dns_then_ip"), "xr")

    def test_dns_san_before_ip_san_single_connection(self):
        self.assertEqual(self.device("dns_then_ip", single_connect=True), "xr")

    def test_dns_san_before_ip_san_from_another_address(self):
        """IP:127.0.0.65 (device xr) from 127.0.0.9 selects nothing, and no device has the DNS name.

        An IP address SAN selects a device only if it is the peer's address,
        so the device of the address (localhost) answers, not xr.
        """
        self.assertEqual(self.device("dns_then_ip", source="127.0.0.9"), "localhost")

    def test_several_dns_sans(self):
        self.assertEqual(self.device("dns_names", source="127.0.0.9"), "dnsnas")

    def test_ip_san_before_dns_san(self):
        self.assertEqual(self.device("ip_then_dns"), "xr")

    def test_ip_san_twice(self):
        self.assertEqual(self.device("ip_twice"), "xr")


class AutoDetect(TlsTestCase):
    """#236: "tls auto-detect = yes" in the realm made the daemon expect TLS only where spawnd said "tls = yes".

    With auto-detection, TLS and plain TACACS+ share a port: the first
    bytes of a connection decide. Before 238653a a TLS session on a plain
    listener was dropped after the handshake ("rejected [tac_read]"); with
    238653a alone plain sessions broke instead (fixed in 0a1e650).
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + "\ttls auto-detect = yes\n" + POLICY

    def test_issue236_tls_on_a_listener_without_tls(self):
        self.assertEqual(self.device_and_transport(self.connect_tls(listener=None)),
                         {"tactest-device": "certnas", "tactest-transport": "tls"})

    def test_issue236_plain_on_a_listener_without_tls(self):
        self.assertEqual(self.device_and_transport(self.connect()),
                         {"tactest-device": "localhost", "tactest-transport": "tcp"})

    def test_issue236_both_on_a_tls_listener(self):
        """With "tls = yes" on the listener, auto-detection is the fallback to plain TACACS+."""
        self.assertEqual(self.device_and_transport(self.connect_tls()),
                         {"tactest-device": "certnas", "tactest-transport": "tls"})
        self.assertEqual(self.device_and_transport(self.connect(listener="tls")),
                         {"tactest-device": "localhost", "tactest-transport": "tcp"})


def client_hello(record_version):
    """The ClientHello of Python's ssl module, with the record layer version 3.<record_version>.

    RFC 5246 appendix E.1: a client may send any {03,XX} as the record
    version of its first ClientHello, for example {03,00}; RFC 8446
    section 5.1 allows 0x0301 and 0x0303.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    obj = ctx.wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO())
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = out.read()
    return hello[:2] + bytes([record_version]) + hello[3:]


class AutoDetectRecordVersion(TlsTestCase):
    """Auto-detection takes a ClientHello with every record version 3.x (43a0aa99 took 3.1 and 3.3 only)."""

    BODY = TLS_REALM + "\ttls auto-detect = yes\n\ttls min version = TLSv1.2\n" + POLICY

    def answer(self, record_version):
        with socket.create_connection(self.daemon.addr, timeout=5.0) as s:
            s.sendall(client_hello(record_version))
            try:
                return s.recv(5)
            except (ConnectionError, socket.timeout):
                return b""

    def test_record_versions(self):
        for v in (0, 1, 2, 3):
            with self.subTest(record_version="3.%d" % v):
                self.assertEqual(self.answer(v)[:1], b"\x16", "no TLS handshake record in the answer")


class ListenerTlsAuto(TlsTestCase):
    """#236, second part: "tls = auto" on a spawnd listener (0a1e650) auto-detects on that listener only."""

    LISTEN = {"auto": "tls = auto"}
    BODY = TLS_REALM + POLICY

    def test_issue236_tls_auto_listener_takes_tls(self):
        self.assertEqual(self.device_and_transport(self.connect_tls(listener="auto")),
                         {"tactest-device": "certnas", "tactest-transport": "tls"})

    def test_issue236_tls_auto_listener_takes_plain(self):
        self.assertEqual(self.device_and_transport(self.connect(listener="auto")),
                         {"tactest-device": "localhost", "tactest-transport": "tcp"})

    def test_plain_listener_does_not_auto_detect(self):
        self.assertRefused(lambda: self.connect_tls(listener=None))


REJECT_LOG_FIELDS = ("version", "error_code", "error", "verify_code", "verify", "hint")

REJECT_LOG = """
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid}$${FS}$${tls.conn.version}$${FS}$${tls.conn.error.code}$${FS}$${tls.conn.error}$${FS}$${tls.peer.cert.verify.code}$${FS}$${tls.peer.cert.verify}$${FS}$${hint}"
	}
	connection log = connection
"""


PROTOCOL_LOG = """
	log connection {
		destination = "$tmp/connection.log"
		connection format = "$${msgid}$${FS}$${realm}$${FS}$${hint}"
	}
	connection log = connection
"""


class AaaProtocolAllowedTls(TlsTestCase):
    """aaa.protocol.allowed and TLS: tacacs.tls and tacacs.tcp are two protocols (#339, #342).

    A realm for TACACS+ over TLS only (RFC 9887) refuses plain TACACS+,
    also on a listener without TLS; a realm for plain TACACS+ refuses a
    TLS client. The connection log gives the refused protocol as the hint
    of the CONN-REJECT record.
    """

    LISTEN = {
        "tls-only": "tls = yes realm = tls-only",
        "tls-only-plain": "realm = tls-only",
        "tcp-only": "realm = tcp-only",
        "tcp-only-tls": "tls = yes realm = tcp-only",
    }
    BODY = TLS_REALM + PROTOCOL_LOG + POLICY + """
	realm tls-only { aaa.protocol.allowed = tacacs.tls }
	realm tcp-only { aaa.protocol.allowed = tacacs.tcp }
"""

    def assert_reject_logged(self, realm, protocol):
        self.wait_log("connection", "CONN-REJECT\t%s\t%s not in aaa.protocol.allowed\n" % (realm, protocol))

    def test_tls_only_realm(self):
        self.assertTrue(self.connect_tls(listener="tls-only").pap("alice", "alicepw").ok)
        c = self.connect(listener="tls-only-plain", timeout=10.0)
        c.send(tacacs.Packet.authen_start(user="alice"))
        self.assertTrue(c.closed())
        self.assert_reject_logged("tls-only", "tacacs.tcp")

    def test_tcp_only_realm(self):
        self.assertTrue(self.connect(listener="tcp-only").pap("alice", "alicepw").ok)
        self.assertRefused(lambda: self.connect_tls(listener="tcp-only-tls"))
        self.assert_reject_logged("tcp-only", "tacacs.tls")


def tls11_client_hello():
    """A ClientHello of a client that speaks TLS 1.1 at most (no supported_versions extension)."""
    body = b"\x03\x02" + os.urandom(32) + b"\x00" + b"\x00\x04\xc0\x13\x00\x2f" + b"\x01\x00"
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class TlsRejectReason(TlsTestCase):
    """A failed TLS handshake: the connection log says why.

    The syslog line of the reject carried the OpenSSL error ("rejected
    (error:0A000418:SSL routines::tlsv1 alert unknown ca)"), but the
    CONN-REJECT record of the connection log got nothing of it:
    accept_control_tls() handed the error text to reject_conn() for
    syslog only, and ${hint}, documented as the error message for TLS
    failures, stayed empty. ${tls.conn.error} and ${tls.conn.error.code}
    give the OpenSSL error, ${tls.peer.cert.verify} and
    ${tls.peer.cert.verify.code} the result of the client certificate
    verification. The daemon is started in every test, as the format
    uses variables an older daemon rejects.
    """

    BODY = None
    CLIENTS = {"certnas": "/CN=certnas.tactest"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.other = tls.CA(cls.__name__ + "-other")
        cls.certs["untrusted"] = cls.other.issue("untrusted", "/CN=certnas.tactest")
        cls.certs["expired"] = cls.ca.issue("expired", "/CN=certnas.tactest", expired=True)

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            if not cls._failed:
                cls.other.remove()

    def record(self, client, msgid="CONN-REJECT"):
        """Run client(daemon) against a daemon of this test; the fields of the first msgid record."""
        d = self.start_daemon(TLS_REALM % self.paths + REJECT_LOG + POLICY, listen={"tls": "tls = yes"})
        try:
            client(d)
        except (OSError, ssl.SSLError, tacacs.Closed):
            pass
        for line in d.wait_log("connection", msgid + "\t").splitlines():
            fields = line.split("\t")
            if fields[0].endswith(" " + msgid):
                return dict(zip(REJECT_LOG_FIELDS, fields[1:]))

    def tls_client(self, ctx):
        def client(d):
            c = self.connect(daemon=d, listener="tls", tls=ctx, server_hostname="localhost", timeout=10.0)
            c.pap("alice", "alicepw")   # TLS 1.3: a refused client certificate shows up after the handshake
        return client

    def raw_client(self, data):
        def client(d):
            with socket.create_connection((d.address, d.ports["tls"]), timeout=5) as s:
                if data:
                    s.sendall(data)
                    s.settimeout(2)
                    try:
                        while s.recv(4096):
                            pass
                    except OSError:
                        pass
        return client

    def assertRejected(self, r, code, error, verify_code="", verify=""):
        self.assertIsNotNone(r, "no CONN-REJECT record")
        self.assertEqual((r["error_code"], r["error"], r["verify_code"], r["verify"]), (code, error, verify_code, verify))
        self.assertEqual(r["hint"], "error:%s:SSL routines::%s" % (code, error))

    def test_client_does_not_trust_the_server(self):
        """The case from the field: the device has the wrong CA and aborts with an alert."""
        r = self.record(self.tls_client(self.other.context(self.certs["certnas"])))
        self.assertRejected(r, "0A000418", "tlsv1 alert unknown ca")
        self.assertEqual(r["version"], "TLSv1.3")

    def test_client_certificate_from_an_unknown_ca(self):
        r = self.record(self.tls_client(self.context("untrusted")))
        self.assertRejected(r, "0A000086", "certificate verify failed", "20", "unable to get local issuer certificate")

    def test_expired_client_certificate(self):
        r = self.record(self.tls_client(self.context("expired")))
        self.assertRejected(r, "0A000086", "certificate verify failed", "10", "certificate has expired")

    def test_no_client_certificate(self):
        """The handshake succeeds, the daemon refuses afterwards: no OpenSSL error, the reason is in ${hint}."""
        r = self.record(self.tls_client(self.context()))
        self.assertEqual(r, dict(version="TLSv1.3", error_code="", error="", verify_code="", verify="", hint="no cert"))

    def test_tcp_close_without_handshake(self):
        self.assertRejected(self.record(self.raw_client(b"")), "0A000126", "unexpected eof while reading")

    def test_not_tls(self):
        self.assertRejected(self.record(self.raw_client(b"GET / HTTP/1.0\r\n\r\n")), "0A00009C", "http request")

    def test_tls11_only_client(self):
        r = self.record(self.raw_client(tls11_client_hello()))
        self.assertRejected(r, "0A000102", "unsupported protocol")
        self.assertEqual(r["version"], "TLSv1.1")

    def test_accepted_connection_has_no_error(self):
        r = self.record(self.tls_client(self.context("certnas")), "CONN-START")
        self.assertEqual(r, dict(version="TLSv1.3", error_code="", error="", verify_code="", verify="", hint=""))


PSK_KEY = "0123456789abcdef0123456789abcdef"

PSK = """
	tls psk = yes
	tls cipher-suites = TLS_AES_128_GCM_SHA256
	device psknas {
		tls psk id = psknas
		tls psk key = hex %s
	}
	device pskclear {
		tls psk id = pskclear
		tls psk key = clear demoDemoDemoDemo
	}
	device psk6 {
		tls psk id = psk6
		tls psk key = 6 '_ifbOASUKMTdIGXHEXTBPDWF[`CeFOBY^GgMVcAbMQAAB' # demoDemoDemoDemo
	}
	type6-key = demo
""" % PSK_KEY


class Psk(TlsTestCase):
    """TLS 1.3 with a pre-shared key, through "openssl s_client -psk".

    The PSK identity is the device name here. An identity that names no
    device ("tls psk id = nas1@lab" on a device of another name) makes the
    worker use an uninitialized pointer (by_address in accept_control_tls(),
    #278), so these tests don't go there.
    """

    LISTEN = {"psk": "tls = yes tls psk = yes"}
    BODY = PSK + policy(("psknas", "pskclear", "localhost"))
    CLIENTS = {}

    def connect_psk(self, identity="psknas", key=PSK_KEY, timeout=10.0, **kw):
        sock = tls.PskSocket((self.daemon.address, self.daemon.ports["psk"]), identity, key, timeout=timeout, **kw)
        return self.connect(sock=sock, timeout=timeout)

    def test_pap_over_psk(self):
        c = self.connect_psk()
        self.assertTrue(c.pap("alice", "alicepw").ok)
        r = c.author("alice", ["service=shell", "cmd="])
        self.assertIn("tactest-transport=tls", r.args)

    def test_psk_identity_selects_the_device(self):
        r = self.connect_psk().author("alice", ["service=shell", "cmd="])
        self.assertTrue(r.ok, r)
        self.assertIn("tactest-device=psknas", r.args)

    def test_clear_text_psk(self):
        self.assertTrue(self.connect_psk("pskclear", b"demoDemoDemoDemo".hex()).pap("alice", "alicepw").ok)

    def test_type6_psk(self):
        self.assertTrue(self.connect_psk("psk6", b"demoDemoDemoDemo".hex()).pap("alice", "alicepw").ok)

    def test_type6_psk_encrypted_text_is_refused(self):
        self.assertRefused(lambda: self.connect_psk("psk6", b"_ifbOASUKMTdIGXHEXTBPDWF[`CeFOBY^GgMVcAbMQAAB".hex()))

    def test_wrong_psk_is_refused(self):
        self.assertRefused(lambda: self.connect_psk(key="00" * 16))

    def test_unknown_identity_is_refused(self):
        self.assertRefused(lambda: self.connect_psk(identity="nosuchnas"))

    def test_suite_not_in_cipher_suites_is_refused(self):
        self.assertRefused(lambda: self.connect_psk(cipher="TLS_CHACHA20_POLY1305_SHA256"))


class PskDefaultCipherSuites(TlsTestCase):
    """TLS 1.3 PSK with the default "tls cipher-suites": the session takes the suite that the handshake selects."""

    LISTEN = Psk.LISTEN
    BODY = PSK.replace("\ttls cipher-suites = TLS_AES_128_GCM_SHA256\n", "") + policy(("psknas", "localhost"))
    CLIENTS = {}

    def pap_with_cipher(self, cipher):
        sock = tls.PskSocket((self.daemon.address, self.daemon.ports["psk"]), "psknas", PSK_KEY, timeout=10.0,
                             cipher=cipher)
        return self.connect(sock=sock, timeout=10.0).pap("alice", "alicepw").ok

    def test_last_suite_of_the_list(self):
        """psk_find_session_cb() took the first suite of the list, not the one of the handshake."""
        self.assertTrue(self.pap_with_cipher("TLS_AES_128_GCM_SHA256"))

    def test_second_suite_of_the_list(self):
        self.assertTrue(self.pap_with_cipher("TLS_CHACHA20_POLY1305_SHA256"))

    def test_sha384_suite_first(self):
        """The SHA-256 PSK of s_client needs a SHA-256 suite; psk_server_cb() makes OpenSSL prefer one."""
        self.assertTrue(self.pap_with_cipher("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"))

    def test_only_sha384_suite_is_refused(self):
        """No suite matches the SHA-256 hash of the s_client PSK (RFC 8446 4.2.11)."""
        self.assertRefused(lambda: self.pap_with_cipher("TLS_AES_256_GCM_SHA384"))


RADSEC = """
	include = "%s"
	user alice {
		password login = clear alicepw
		password pap = login
	}
	profile radius {
		script {
			if (aaa.protocol == radius) {
				if (device.name == certnas.tactest) set radius[Reply-Message] = "certnas"
				permit
			}
		}
	}
	ruleset {
		rule { script { profile = radius permit } }
	}
""" % os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg")


class RadiusOverTls(TlsTestCase):
    """RADIUS over TLS (RFC 6614) on a TLS listener: the daemon tells it from TACACS+ by the first bytes."""

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + DEVICES + RADSEC

    def radsec(self, client="certnas"):
        return self.radius("radsec", listener="tls", tls=self.context(client))

    def test_access_accept(self):
        r = self.radsec().access_request("alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"certnas"], "device not selected by the certificate")
        self.assertTrue(r.message_authenticator, "no valid Message-Authenticator in the reply")

    def test_access_reject(self):
        self.assertEqual(self.radsec().access_request("alice", "wrong").code_name, "Access-Reject")

    def test_issue281_no_message_authenticator_needed_over_tls(self):
        """#281 (3): over TLS a request without Message-Authenticator is answered (bug compatibility 32 not set)."""
        self.assertNotIn("bug compatibility", self.BODY)
        r = self.radsec().access_request("alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)

    def test_wrong_shared_secret_gets_no_accept(self):
        """Over TLS the shared secret is "radsec"; a request under another one is not accepted."""
        c = self.radius("not-radsec", listener="tls", tls=self.context("certnas"), timeout=2.0)
        req = radius.Packet(radius.ACCESS_REQUEST)
        password = radius.encrypt_password("alicepw", "not-radsec", req.authenticator)
        req.attributes = [(radius.USER_NAME, b"alice"), (radius.USER_PASSWORD, password)]
        c.send_raw(req.encode("not-radsec", message_authenticator=True))
        try:
            r = radius.Packet.decode(c.recv_raw())
        except (TimeoutError, ConnectionError, ssl.SSLError):
            return
        self.assertNotEqual(r.code_name, "Access-Accept", r)


class ListenerAaaProtocol(TlsTestCase):
    """aaa.protocol on a TLS listener: TACACS+ over TLS and RADIUS over TLS each get their own listener."""

    LISTEN = {"tacacs-tls": "tls = yes aaa.protocol = tacacs.tls", "radius-tls": "tls = yes aaa.protocol = radius.tls"}
    BODY = TLS_REALM + DEVICES + RADSEC

    def radsec(self, listener):
        return self.radius("radsec", listener=listener, tls=self.context("certnas"), timeout=2.0)

    def test_tacacs_tls(self):
        self.assertTrue(self.connect_tls(listener="tacacs-tls").pap("alice", "alicepw").ok)
        with self.assertRaises((TimeoutError, ConnectionError, ssl.SSLError)):
            self.radsec("tacacs-tls").access_request("alice", "alicepw")

    def test_radius_tls(self):
        self.assertEqual(self.radsec("radius-tls").access_request("alice", "alicepw").code_name, "Access-Accept")
        self.assertRefused(lambda: self.connect_tls(listener="radius-tls"))


TLS12 = ssl.TLSVersion.TLSv1_2


class TlsMinVersionCase(TlsTestCase):
    LISTEN = {"tls": "tls = yes", "tacacs-tls": "tls = yes aaa.protocol = tacacs.tls",
              "radius-tls": "tls = yes aaa.protocol = radius.tls"}
    MIN_VERSION = ""

    @classmethod
    def setUpClass(cls):
        cls.BODY = TLS_REALM + cls.MIN_VERSION + DEVICES + RADSEC
        super().setUpClass()

    def radsec12(self, listener):
        """An Access-Request over a TLS 1.2 session."""
        c = self.radius("radsec", listener=listener, tls=self.context("certnas", minimum=TLS12, maximum=TLS12), timeout=5.0)
        return c.access_request("alice", "alicepw").code_name

    def tacacs12(self, listener):
        return self.connect(listener=listener, tls=self.context("certnas", minimum=TLS12, maximum=TLS12),
                            server_hostname="localhost", timeout=10.0)


class TlsMinVersion(TlsMinVersionCase):
    """The lowest TLS version: RADIUS over TLS (RFC 6614) takes TLS 1.2, TACACS+ over TLS (RFC 9887) only TLS 1.3.

    Without "tls min version", the aaa.protocol of the listener decides;
    a listener without one gets TLS 1.3. The realm-wide minimum on the
    SSL_CTX had no effect: every connection set its own minimum from the
    TLS versions of the listener, TLS 1.2 for "tls = yes".
    """

    def test_radius_tls_takes_tls12(self):
        self.assertEqual(self.radsec12("radius-tls"), "Access-Accept")

    def test_tacacs_tls_refuses_a_tls12_handshake(self):
        self.assertProtocolVersionRefused(lambda: self.tacacs12("tacacs-tls"))

    def test_listener_without_aaa_protocol_refuses_a_tls12_handshake(self):
        self.assertProtocolVersionRefused(lambda: self.radsec12("tls"))

    def test_tls13_on_every_listener(self):
        self.assertTrue(self.connect_tls(listener="tacacs-tls").pap("alice", "alicepw").ok)
        self.assertTrue(self.connect_tls(listener="tls").pap("alice", "alicepw").ok)
        r = self.radius("radsec", listener="radius-tls", tls=self.context("certnas")).access_request("alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept")


class TlsMinVersionTls13(TlsMinVersionCase):
    """tls min version = TLSv1.3 holds for RADIUS over TLS as well."""

    MIN_VERSION = "\ttls min version = TLSv1.3\n"

    def test_radius_tls_refuses_a_tls12_handshake(self):
        self.assertProtocolVersionRefused(lambda: self.radsec12("radius-tls"))


class TlsMinVersionTls12(TlsMinVersionCase):
    """tls min version = TLSv1.2 lets a TLS 1.2 handshake through anywhere; TACACS+ still answers only TLS 1.3."""

    MIN_VERSION = "\ttls min version = TLSv1.2\n"

    def test_radius_over_tls12_without_aaa_protocol(self):
        self.assertEqual(self.radsec12("tls"), "Access-Accept")

    def test_tacacs_over_tls12_gets_no_answer(self):
        """The handshake goes through; tac_read() refuses the first packet of a TLS 1.2 session."""
        c = self.tacacs12("tacacs-tls")
        self.assertEqual(c.sock.version(), "TLSv1.2")
        self.assertRefused(lambda: c)


class TlsMinVersionBugCompatibility(TlsMinVersionCase):
    """bug compatibility 128 of the device of the address: TACACS+ over TLS 1.2, as before."""

    MIN_VERSION = """
	device oldnas {
		address = 127.0.0.66
		key = oldkey
		tls.peer.cert.validation = none
		bug compatibility = 128
	}
"""

    def test_tacacs_over_tls12(self):
        c = self.connect(listener="tacacs-tls", tls=self.context(None, minimum=TLS12, maximum=TLS12), source="127.0.0.66",
                         server_hostname="localhost", timeout=10.0)
        self.assertEqual(c.sock.version(), "TLSv1.2")
        self.assertTrue(c.pap("alice", "alicepw").ok)


class TlsMinVersionSniCase(TlsTestCase):
    def radsec(self, sni, version):
        listener, = self.LISTEN
        ctx = self.context("certnas", minimum=version, maximum=version)
        ctx.check_hostname = False
        raw = socket.create_connection((self.daemon.address, self.daemon.ports[listener]), timeout=5.0)
        self.addCleanup(raw.close)
        sock = ctx.wrap_socket(raw, server_hostname=sni)
        return self.radius("radsec", tcp=True, listener=listener, sock=sock).access_request("alice", "alicepw").code_name


class TlsMinVersionSni(TlsMinVersionSniCase):
    """The realm that the SNI selects sets the lowest TLS version, not the realm of the listener."""

    LISTEN = {"radius-tls": "tls = yes aaa.protocol = radius.tls"}
    BODY = TLS_REALM + """
	tls sni required = yes
	tls sni = localhost
	realm strict {
		tls sni = strict.tactest
		tls min version = TLSv1.3
		log connection {
			destination = "$tmp/connection.log"
			connection format = "$${msgid}$${FS}$${realm}"
		}
		connection log = connection
	}
""" + DEVICES + RADSEC

    def test_tls12_for_the_realm_of_the_listener(self):
        self.assertEqual(self.radsec("localhost", TLS12), "Access-Accept")

    def test_tls13_for_the_realm_of_the_sni(self):
        self.assertEqual(self.radsec("strict.tactest", ssl.TLSVersion.TLSv1_3), "Access-Accept")

    def test_tls12_for_the_realm_of_the_sni_is_refused(self):
        """sni_cb() changed the realm, but the minimum stayed the one of the realm of the listener."""
        self.assertProtocolVersionRefused(lambda: self.radsec("strict.tactest", TLS12))

    def test_tls12_refusal_in_the_log_of_the_realm_of_the_sni(self):
        """The connection log of the realm that the SNI selects records the refused version."""
        self.assertProtocolVersionRefused(lambda: self.radsec("strict.tactest", TLS12))
        self.wait_log("connection", "CONN-REJECT\tstrict\n")


class TlsMinVersionSniLower(TlsMinVersionSniCase):
    """A realm that the SNI selects can set a lower minimum than the realm of the listener.

    OpenSSL selects the version before the servername callback, so the
    minimum of the listener (TLS 1.3 without aaa.protocol) refused the
    TLS 1.2 handshake before sni_cb() could change the realm.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + """
	tls sni required = yes
	tls sni = localhost
	realm lax {
		tls sni = lax.tactest
		tls min version = TLSv1.2
	}
""" + DEVICES + RADSEC

    def test_tls12_for_the_realm_of_the_sni(self):
        self.assertEqual(self.radsec("lax.tactest", TLS12), "Access-Accept")

    def test_tls13_for_the_realm_of_the_sni(self):
        self.assertEqual(self.radsec("lax.tactest", ssl.TLSVersion.TLSv1_3), "Access-Accept")

    def test_tls12_for_the_realm_of_the_listener_is_refused(self):
        self.assertProtocolVersionRefused(lambda: self.radsec("localhost", TLS12))


RADIUS_DEVICES = DEVICES.replace("key = ipkey", "key = ipkey\n\t\tradius.key = radsecret")


class RadiusOverDtls(TlsTestCase):
    """RADIUS over DTLS (RFC 7360) on a "protocol = UDP tls = yes" listener, through "openssl s_client -dtls1_2"."""

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls"}
    BODY = TLS_REALM + RADIUS_DEVICES + RADSEC

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available():
            raise unittest.SkipTest("openssl s_client has no DTLS")
        super().setUpClass()

    def dtls(self, client="certnas"):
        sock = tls.DtlsSocket((self.daemon.address, self.daemon.ports["dtls"]), self.ca.cert, self.certs[client],
                              timeout=10.0)
        return self.radius("radius/dtls", listener="dtls", sock=sock, timeout=10.0)

    def test_access_accept(self):
        r = self.dtls().access_request("alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [b"certnas"], "device not selected by the certificate")

    def test_access_reject(self):
        self.assertEqual(self.dtls().access_request("alice", "wrong").code_name, "Access-Reject")

    def test_several_requests_in_one_session(self):
        c = self.dtls()
        for password, code in (("alicepw", "Access-Accept"), ("wrong", "Access-Reject"), ("alicepw", "Access-Accept")):
            with self.subTest(password=password):
                self.assertEqual(c.access_request("alice", password).code_name, code)

    def test_unknown_certificate_name_falls_back_to_the_address(self):
        r = self.dtls("nobody").access_request("alice", "alicepw")
        self.assertEqual(r.code_name, "Access-Accept", r)
        self.assertEqual(r.get(radius.REPLY_MESSAGE), [], "a device other than localhost selected")

    def test_accounting(self):
        r = self.dtls().accounting_request([(radius.USER_NAME, b"alice"),
                                            (radius.ACCT_STATUS_TYPE, struct.pack("!I", 1))])
        self.assertEqual(r.code_name, "Accounting-Response", r)

    @needs_loopback_net
    def test_plain_radius_on_the_dtls_listener_gets_no_answer(self):
        """The same request that the plain UDP listener accepts."""
        plain = self.radius("radsecret", source="127.0.0.9")
        self.assertEqual(plain.access_request("alice", "alicepw", message_authenticator=True).code_name,
                         "Access-Accept")
        c = self.radius("radsecret", listener="dtls", source="127.0.0.9", timeout=2.0)
        with self.assertRaises(TimeoutError):
            c.access_request("alice", "alicepw", message_authenticator=True)


class RadiusDtlsAutoDetect(RadiusOverDtls):
    """"tls = auto" on the UDP listener: DTLS and plain RADIUS on the same port."""

    LISTEN = {"dtls": "protocol = UDP tls = auto"}

    test_plain_radius_on_the_dtls_listener_gets_no_answer = None    # the port takes plain RADIUS too

    @needs_loopback_net
    def test_plain_radius_on_the_same_port(self):
        c = self.radius("radsecret", listener="dtls", source="127.0.0.9")
        self.assertEqual(c.access_request("alice", "alicepw", message_authenticator=True).code_name, "Access-Accept")

    @needs_loopback_net
    def test_datagram_the_dtls_check_refuses_keeps_the_least_recently_used_connection(self):
        """Only a record that accept_control_check_tls() takes for DTLS skips the RADIUS length check."""
        self.assertDatagramsKeepTheConnection(self.CONFIG, (
            ("handshake of no DTLS version", b"\x16\xfe\x01" + bytes(17)),
            ("application data of no DTLS version", b"\x17\xfe\x01" + bytes(17)),
            ("shorter than the header check", b"\x16\xfe\xfd\x00\x00")))


class RadiusDtlsRealmAutoDetect(RadiusDtlsAutoDetect):
    """"tls auto-detect = yes" in the realm: a plain UDP listener takes DTLS too."""

    LISTEN = {"dtls": "protocol = UDP"}
    BODY = RadiusOverDtls.BODY + "\ttls auto-detect = yes\n"


class RadiusDtlsListenerRealmAutoDetect(RadiusDtlsAutoDetect):
    """"tls auto-detect = yes" in the realm also on a "tls = yes" UDP listener: plain RADIUS works there too."""

    LISTEN = {"dtls": "protocol = UDP tls = yes"}
    BODY = RadiusOverDtls.BODY + "\ttls auto-detect = yes\n"


class RadiusDtlsRealmAutoDetectOff(RadiusOverDtls):
    """"tls auto-detect = no" in the realm on a "tls = auto" UDP listener: the listener takes DTLS only."""

    LISTEN = {"dtls": "protocol = UDP tls = auto"}
    BODY = RadiusOverDtls.BODY + "\ttls auto-detect = no\n"


class RadiusOverDtlsPsk(TlsTestCase):
    """DTLS 1.2 with a pre-shared key in a realm without a certificate, through "openssl s_client -psk"."""

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes tls psk = yes", "auto": "protocol = UDP tls = auto tls psk = yes"}
    CIPHER = "PSK-AES128-GCM-SHA256"
    BODY = PSK + DEVICES + RADSEC + '\ttls ciphers = "%s"\n' % CIPHER
    CLIENTS = {}

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available():
            raise unittest.SkipTest("openssl s_client has no DTLS")
        super().setUpClass()

    def test_access_accept(self):
        for listener in ("dtls", "auto"):
            with self.subTest(listener=listener):
                sock = tls.SClientSocket((self.daemon.address, self.daemon.ports[listener]),
                                         ["-dtls1_2", "-timeout", "-psk_identity", "psknas", "-psk", PSK_KEY,
                                          "-cipher", self.CIPHER], timeout=10.0)
                c = self.radius("radius/dtls", listener=listener, sock=sock, timeout=10.0)
                self.assertEqual(c.access_request("alice", "alicepw").code_name, "Access-Accept")


class Tls12PskDefaultCiphers(TlsTestCase):
    """TLS 1.2 and DTLS 1.2 PSK without "tls ciphers": the default list has a PSK cipher.

    The default had ECDHE-ECDSA and ECDHE-RSA ciphers only, so a PSK
    client without a certificate got "no shared cipher".
    """

    UDP = True
    LISTEN = {"tls": "tls = yes tls psk = yes aaa.protocol = radius.tls",
              "dtls": "protocol = UDP tls = yes tls psk = yes"}
    BODY = PSK + DEVICES + RADSEC
    CLIENTS = {}

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available():
            raise unittest.SkipTest("openssl s_client has no DTLS")
        super().setUpClass()

    def access_request(self, listener, version, secret, **kw):
        sock = tls.SClientSocket((self.daemon.address, self.daemon.ports[listener]),
                                 [version, "-psk_identity", "psknas", "-psk", PSK_KEY], timeout=10.0)
        c = self.radius(secret, listener=listener, sock=sock, timeout=10.0, **kw)
        try:
            return c.access_request("alice", "alicepw").code_name
        except (ConnectionError, radius.ProtocolError) as e:
            self.fail("%s\n%s" % (e, sock.stderr()))

    def test_radius_over_tls12(self):
        self.assertEqual(self.access_request("tls", "-tls1_2", "radsec", tcp=True), "Access-Accept")

    def test_radius_over_dtls12(self):
        self.assertEqual(self.access_request("dtls", "-dtls1_2", "radius/dtls"), "Access-Accept")


@needs_loopback_net
class DtlsAutoDetectWithoutContext(TlsTestCase):
    """"tls = auto" in a realm without a certificate or a PSK: the worker cannot take DTLS."""

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = auto"}
    BODY = None

    def test_dtls_record_keeps_the_least_recently_used_connection(self):
        self.assertDatagramsKeepTheConnection(DEVICES + RADSEC, (("ClientHello record", b"\x16\xfe\xfd" + bytes(17)),))


class PskRealmWithoutCertificate(TlsTestCase):
    """"tls psk = yes" and no certificate: a handshake without a PSK has no SSL context and is refused."""

    UDP = True
    LISTEN = {"tls": "tls = yes", "dtls": "protocol = UDP tls = yes"}
    BODY = PSK + DEVICES + RADSEC
    CLIENTS = {}

    def test_tls_without_psk_is_refused(self):
        self.assertRefused(lambda: self.connect_tls(client=None))

    def test_dtls_without_psk_is_refused(self):
        c = self.radius("radius/dtls", listener="dtls", timeout=2.0)
        c.send_raw(b"\x16\xfe\xfd" + bytes(10))
        with self.assertRaises(TimeoutError):
            c.recv_raw()


class DtlsMinimumVersion(TlsTestCase):
    """DTLS 1.2 is the minimum (doc/spawnd.html: "tls = yes" is DTLSv1.2 and DTLSv1.3 for UDP).

    "tls ciphers" with @SECLEVEL=0 takes away the OpenSSL security level,
    which refuses DTLS 1.0 on its own; only the minimum version is left.
    """

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes", "auto": "protocol = UDP tls = auto", "plain": "protocol = UDP"}
    WEAK = "DEFAULT:@SECLEVEL=0"
    BODY = (TLS_REALM + '\ttls ciphers = "%s"\n' % WEAK
            + DEVICES.replace("key = ipkey", "key = ipkey\n\t\tradius.key = radsecret") + RADSEC)

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available("-dtls1"):
            raise unittest.SkipTest("openssl s_client has no -dtls1 (DTLS 1.0)")
        super().setUpClass()

    def request(self, listener, version):
        sock = tls.DtlsSocket((self.daemon.address, self.daemon.ports[listener]), self.ca.cert, self.certs["certnas"],
                              timeout=5.0, version=version, cipher=self.WEAK)
        return self.radius("radius/dtls", listener=listener, sock=sock, timeout=5.0).access_request("alice", "alicepw")

    def test_dtls12_is_accepted(self):
        for listener in ("dtls", "auto"):
            with self.subTest(listener=listener):
                self.assertEqual(self.request(listener, "-dtls1_2").code_name, "Access-Accept")

    def test_dtls10_is_refused(self):
        for listener in ("dtls", "auto"):
            with self.subTest(listener=listener):
                with self.assertRaises((TimeoutError, ConnectionError)):
                    self.request(listener, "-dtls1")


class DtlsMinimumVersionRealmAutoDetect(DtlsMinimumVersion):
    """"tls auto-detect = yes" in the realm: the worker sets the DTLS versions of a plain UDP listener."""

    BODY = DtlsMinimumVersion.BODY + "\ttls auto-detect = yes\n"

    def test_dtls12_is_accepted(self):
        self.assertEqual(self.request("plain", "-dtls1_2").code_name, "Access-Accept")

    def test_dtls10_is_refused(self):
        with self.assertRaises((TimeoutError, ConnectionError)):
            self.request("plain", "-dtls1")


@needs_loopback_net
class DtlsAutoDetectWithoutVersions(TlsTestCase):
    """Realm auto-detection on a plain UDP listener, "tls psk = yes" and no certificate: no DTLS versions."""

    UDP = True
    LISTEN = {"dtls": "protocol = UDP"}
    BODY = None

    def test_dtls10_record_keeps_the_least_recently_used_connection(self):
        """The record version DTLS 1.0 of a ClientHello counts only next to DTLS versions."""
        self.assertDatagramsKeepTheConnection(PSK + DEVICES + RADSEC + "\ttls auto-detect = yes\n",
                                              (("ClientHello record of DTLS 1.0", b"\x16\xfe\xff" + bytes(17)),))


class DtlsVersionKeywords(unittest.TestCase):
    """spawnd "tls = DTLSv1.0" is a parse error; DTLSv1.2 is the oldest DTLS version."""

    def parse(self, versions):
        if "openssl" not in features():
            self.skipTest("tac_plus-ng built without OpenSSL")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "dtls.cfg")
            with open(path, "w") as f:
                f.write("id = spawnd { listen = { port = 4949 protocol = UDP tls = %s } }\nid = tac_plus-ng { }\n"
                        % versions)
            return parse_only(path)

    def test_dtls10_is_a_parse_error(self):
        code, out = self.parse("DTLSv1.0")
        self.assertGreater(code, 0, out)
        self.assertIn("'DTLSv1.0'", out)

    def test_dtls12_parses(self):
        code, out = self.parse("DTLSv1.2")
        self.assertEqual(code, 0, out)


@unittest.skipUnless(LINUX, "CPU time from /proc")
class PeerCloses(TlsTestCase):
    """PR 201, 203, 204: a connection the peer closed in the middle of a packet kept the worker busy.

    recv_inject() took the 0 of recv() at EOF for data, so the worker read
    the closed socket again and again (CPU, CLOSE_WAIT). Rewritten in
    9f1167f/866f730 instead of the PRs. For every transport: send a part
    of a packet, close, and the worker must stay idle; the socket check
    after the test sees whether it closed its end.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + DEVICES.replace("key = ipkey", "key = ipkey\n\t\tradius.key = radsecret") + RADSEC

    def idle_after(self, close):
        (worker,) = self.daemon.workers()
        close()
        time.sleep(0.2)
        before = cpu_seconds(worker)
        time.sleep(1.5)
        self.assertLess(cpu_seconds(worker) - before, 0.5, "the worker is busy after the peer closed")

    def half(self, data):
        return data[:len(data) // 2]

    def test_peer_closes_plain_tacacs(self):
        c = self.connect()
        c.send_raw(self.half(tacacs.Packet.authen_start(user="alice").encode("tactest")))
        self.idle_after(c.close)

    def test_peer_closes_during_the_tls_handshake(self):
        s = socket.create_connection((self.daemon.address, self.daemon.ports["tls"]), timeout=5)
        self.addCleanup(s.close)
        # the beginning of a TLS record with a ClientHello
        s.sendall(bytes([0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03]))
        self.idle_after(s.close)

    def test_peer_closes_tacacs_over_tls(self):
        c = self.connect_tls()
        c.send_raw(self.half(tacacs.Packet.authen_start(user="alice").encode("")))
        self.idle_after(c.close)

    def test_peer_closes_radius_over_tls(self):
        c = self.radius("radsec", listener="tls", tls=self.context("certnas"))
        req = radius.Packet(radius.ACCESS_REQUEST, attributes=[(radius.USER_NAME, b"alice")])
        c.send_raw(self.half(req.encode("radsec", message_authenticator=True)))
        self.idle_after(c.close)

    @needs_loopback_net
    def test_peer_closes_radius_over_tcp(self):
        c = self.radius("radsecret", tcp=True, source="127.0.0.9")
        req = radius.Packet(radius.ACCESS_REQUEST, attributes=[(radius.USER_NAME, b"alice")])
        c.send_raw(self.half(req.encode("radsecret", message_authenticator=True)))
        self.idle_after(c.close)


@needs_loopback_net
class PeerCertSanValidation(TlsTestCase):
    """tls.peer.cert.san.validation = yes: an IP address SAN selects a device only if it is the peer's address.

    The address SAN was compared with the peer address over its own
    length, 4 bytes for IPv4, but both are kept as IPv4-mapped IPv6
    addresses, whose first 4 bytes are zero: every IPv4 SAN passed, and a
    certificate naming another device's address selected that device.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + """
	device checked {
		address = 127.0.0.9
		key = checkedkey
		tls.peer.cert.san.validation = yes
	}
	device xr {
		address = 127.0.0.65
		key = xrkey
	}
""" + policy(("checked", "xr", "localhost"))
    CLIENTS = {
        "xr_address": ("/CN=nothing.tactest.invalid", "IP:127.0.0.65"),
        "own_address": ("/CN=nothing.tactest.invalid", "IP:127.0.0.9"),
    }

    def device(self, client, source):
        return self.device_and_transport(self.connect_tls(client, source=source))["tactest-device"]

    def test_ip_san_of_another_device_is_ignored(self):
        self.assertEqual(self.device("xr_address", "127.0.0.9"), "checked")

    def test_ip_san_of_the_peer_is_used(self):
        self.assertEqual(self.device("own_address", "127.0.0.9"), "checked")

    def test_by_default_the_ip_san_of_another_device_selects_nothing(self):
        """Without "tls.peer.cert.san.validation = yes" the daemon skips IP address SANs: localhost (127.0.0.0/8) answers."""
        self.assertEqual(self.device("xr_address", "127.0.0.10"), "localhost")


class PeerCertSanCnValidationOfRealm(TlsTestCase):
    """tls.peer.cert.san.validation and tls.peer.cert.cn.validation at realm level, inherited by the devices and child realms.

    The realm parser did not take the two keywords, so a realm-level
    setting failed to parse, and only a device could set them.
    """

    LISTEN = {"tls": "tls = yes", "child": "tls = yes realm = child"}
    REALM = """
	tls.peer.cert.san.validation = yes
	tls.peer.cert.cn.validation = yes
	device certnas.tactest { }
	device ipnas {
		address = 127.0.0.9
		key = ipkey
	}
	realm child {
		device childcert.tactest { welcome banner = "childcert\\n" }
		device childip {
			address = 127.0.0.11
			key = childkey
			welcome banner = "childip\\n"
		}
	}
"""
    BODY = TLS_REALM + REALM + policy(("certnas.tactest", "ipnas", "localhost"))
    CLIENTS = {
        "san": ("/CN=certnas.tactest", "IP:127.0.0.9"),
        "childsan": ("/CN=childcert.tactest", "IP:127.0.0.11"),
        "cnaddress": "/CN=127.0.0.9",
    }
    DEBUG_PACKET = 1 << 5

    def device(self, client, source, listener="tls"):
        return self.device_and_transport(self.connect_tls(client, listener=listener, source=source))["tactest-device"]

    def test_ip_san_of_the_peer_selects_the_device(self):
        """The validated IP address SAN (priority 8) wins over the CN."""
        self.assertEqual(self.device("san", "127.0.0.9"), "ipnas")

    def test_child_realm_inherits_the_san_validation(self):
        """The welcome banner names the device: the profile of the parent realm can't name a device of the child."""
        s = self.connect_tls("childsan", listener="child", source="127.0.0.11").session()
        r = s.start(user="", authen_type=tacacs.AUTHEN_TYPE_ASCII)
        self.assertEqual((r.status_name, r.server_msg), ("GETUSER", "childip\nUsername: "), r)

    def test_cn_address_of_the_peer_is_validated(self):
        d = self.start_daemon(self.BODY % self.paths, listen=self.LISTEN, debug=self.DEBUG_PACKET)
        self.assertEqual(self.device_and_transport(
            self.connect_tls("cnaddress", daemon=d, source="127.0.0.9"))["tactest-device"], "ipnas")
        with open(d.stderr_path) as log:
            self.assertIn("Cert CN IP address validated.", log.read())


class PeerCertValidationOfChildRealm(TlsTestCase):
    """tls.peer.cert.validation: a child realm without the setting takes the value of its parent realm.

    complete_realm() copied the parent value only for a child value of
    "any": a child realm without the setting kept no value, and the
    daemon refused every client certificate for the devices of that
    realm. An explicit "any" in the child got the parent value instead.
    """

    LISTEN = {"child": "tls = yes realm = child", "child-any": "tls = yes realm = child-any"}
    BODY = TLS_REALM + POLICY + """
	realm child {
		device childnas.tactest {
			address = 127.0.0.11
			key = childkey
		}
	}
	realm open {
		tls.peer.cert.validation = none
		realm child-any {
			tls.peer.cert.validation = any
			device childlocal {
				address = 127.0.0.10
				key = childkey
			}
		}
	}
"""
    CLIENTS = {"childnas": "/CN=childnas.tactest"}

    def test_child_realm_without_the_setting_takes_a_client_certificate(self):
        self.assertTrue(self.connect_tls("childnas", listener="child", source="127.0.0.11").pap("alice", "alicepw").ok)

    def test_explicit_any_in_the_child_realm_needs_a_client_certificate(self):
        self.assertRefused(lambda: self.connect_tls(client=None, listener="child-any", source="127.0.0.10"))


class PeerCertIntermediateCa(TlsTestCase):
    """"tls ca-file" with only the intermediate CA that signed the client certificate, not the root."""

    LISTEN = {"tls": "tls = yes"}
    BODY = None
    CLIENTS = {}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        sub = cls.ca.issue("sub", "/O=tactest/CN=tactest sub", ca=True)
        cls.certs["certnas"] = cls.ca.issue("certnas", "/CN=certnas.tactest", issuer=sub)
        cls.sub = sub[0]

    def pap(self, validation):
        body = '\ttls cert-file = "%s"\n\ttls key-file = "%s"\n\ttls ca-file = "%s"\n' % (self.ca.server + (self.sub,))
        body += "\ttls.peer.cert.validation = %s\n" % validation + POLICY
        return self.connect_tls(daemon=self.start_daemon(body, listen=self.LISTEN)).pap("alice", "alicepw").ok

    def test_validation_cert(self):
        """X509_verify_cert_post_handshake() did not take X509_V_FLAG_PARTIAL_CHAIN of the handshake."""
        self.assertTrue(self.pap("cert"))

    def test_validation_any(self):
        self.assertTrue(self.pap("any"))


TLS_PARSE = "id = spawnd { listen = { port = 4949 } }\nid = tac_plus-ng {\n%s}\n"


def parse_realm(ca, body, options=()):
    """tac_plus-ng -P of a configuration with body in its tac_plus-ng block: (exit code, output)."""
    path = ca.path("tls.cfg")
    with open(path, "w") as f:
        f.write(TLS_PARSE % body)
    return parse_only(path, options=options)


def tls_realm(**kw):
    """tls directives, e.g. tls_realm(cert="a.crt", key="a.key"); cert, key, chain, ca, passphrase."""
    names = dict(cert="cert-file", key="key-file", chain="cert-chain", ca="ca-file", passphrase="passphrase")
    return "".join('\ttls %s = "%s"\n' % (names[k], v) for k, v in kw.items())


class Pkcs11(TlsTestCase):
    """"pkcs11:" URIs in the tls directives, served by the test provider tactest/p11store.c.

    The test provider takes the place of pkcs11-provider (OPENSSL_MODULES).
    Its store serves "pkcs11:<path>" from a file, checks the PIN 1234, and
    is at its end right after its last object, as a token is. Skipped for a
    daemon without OpenSSL 3 or without a C compiler for the provider.
    """

    BODY = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cls.setup_provider()
        except BaseException:
            cls.ca.remove()
            raise

    @classmethod
    def setup_provider(cls):
        out = subprocess.run([binary(), "-v"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
        version = re.search(r"/OpenSSL (\d+)\.", out)
        if not version or int(version.group(1)) < 3:
            raise unittest.SkipTest("the daemon has no OpenSSL 3")
        cc = shlex.split(os.environ.get("CC", "")) or ["cc"]
        if not shutil.which(cc[0]):
            raise unittest.SkipTest("no C compiler %s for the test provider" % cc[0])
        p = subprocess.run(cc + ["-E", "-x", "c", "-"], input=b"#include <openssl/core_dispatch.h>\n",
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if p.returncode:
            raise unittest.SkipTest("no OpenSSL 3 core headers (openssl/core_dispatch.h) for %s" % " ".join(cc))
        p = subprocess.run(cc + ["-shared", "-fPIC", "-o", cls.ca.path("pkcs11.so"), os.path.join(TACTEST, "p11store.c")],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if p.returncode:
            raise AssertionError("%s does not compile tactest/p11store.c:\n%s" % (" ".join(cc), p.stdout.decode()))
        modules = os.environ.get("OPENSSL_MODULES")
        cls.addClassCleanup(lambda: os.environ.pop("OPENSSL_MODULES") if modules is None
                            else os.environ.update(OPENSSL_MODULES=modules))
        os.environ["OPENSSL_MODULES"] = cls.ca.dir
        code, out = cls.parse(cls.uri(cls.ca.server[0]), cls.uri(cls.ca.server[1]))
        if code:
            raise AssertionError("the PKCS#11 probe exited with %d:\n%s" % (code, out))

    @staticmethod
    def uri(path):
        return "pkcs11:" + path

    @classmethod
    def parse(cls, cert, key, options=(), **kw):
        kw.setdefault("passphrase", "1234")
        return parse_realm(cls.ca, tls_realm(cert=cert, key=key, **kw), options=options)

    def handshake(self, cert, key, client="certnas", **kw):
        kw.setdefault("passphrase", "1234")
        kw.setdefault("ca", self.ca.cert)
        d = self.start_daemon(tls_realm(cert=cert, key=key, **kw) + POLICY, listen={"tls": "tls = yes"})
        return self.connect_tls(client, daemon=d).pap("alice", "alicepw").ok

    def test_certificate_uri_that_does_not_open_is_a_configuration_error(self):
        """load_cert_from_token() (now load_chain_from_token()) went on with the NULL store of a failed OSSL_STORE_open()."""
        code, out = self.parse(self.uri(self.ca.path("no-such.crt")), self.uri(self.ca.server[1]))
        self.assertEqual(code, 78, out)
        self.assertIn("realm default: tls cert-file: OSSL_STORE_open() of the URI: ", out)    # the reason, not only "no certificate"
        self.assertNotIn("no-such.crt", out)

    def test_pin_for_the_tls_and_the_dtls_context(self):
        """ssl_init() erased the PIN after the key of the TLS context, and the DTLS context got an empty PIN."""
        code, out = self.parse(self.uri(self.ca.server[0]), self.uri(self.ca.server[1]))
        self.assertEqual(code, 0, out)

    def test_psk_without_the_pin_of_a_certificate_uri(self):
        """ssl_init() also checked the PIN of a certificate URI for the PSK contexts, so the realm refused TLS-PSK too."""
        body = tls_realm(cert=self.uri(self.ca.server[0]), key=self.uri(self.ca.server[1]), ca=self.ca.cert) + PSK
        code, out = parse_realm(self.ca, body)
        self.assertEqual(code, 78, out)
        self.assertIn('needs the PIN in "tls passphrase"', out)
        d = self.start_daemon(body + policy(("psknas", "localhost")), listen={"tls": "tls = yes", "psk": "tls = yes tls psk = yes"})
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertTrue(self.connect(daemon=d, sock=sock, timeout=10.0).pap("alice", "alicepw").ok)
        self.assertRefused(lambda: self.connect_tls(daemon=d))

    def test_psk_without_the_pkcs11_provider(self):
        """ssl_init() also loaded the "pkcs11" provider for the PSK contexts, so the realm refused TLS-PSK too."""
        empty = self.ca.path("no-modules")
        os.makedirs(empty, exist_ok=True)
        os.environ["OPENSSL_MODULES"] = empty      # setup_provider() restores it after the class
        body = tls_realm(cert=self.uri(self.ca.server[0]), key=self.uri(self.ca.server[1]), ca=self.ca.cert, passphrase="1234")
        try:
            d = self.start_daemon(body + PSK + policy(("psknas", "localhost")), listen={"tls": "tls = yes", "psk": "tls = yes tls psk = yes"})
        finally:
            os.environ["OPENSSL_MODULES"] = self.ca.dir
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertTrue(self.connect(daemon=d, sock=sock, timeout=10.0).pap("alice", "alicepw").ok)
        self.assertRefused(lambda: self.connect_tls(daemon=d))

    def test_wrong_pin_is_a_configuration_error(self):
        code, out = self.parse(self.uri(self.ca.server[0]), self.uri(self.ca.server[1]), passphrase="4321")
        self.assertEqual(code, 78, out)

    def test_certificate_uri_without_the_certificate_of_the_key_file(self):
        """"no certificate from the URI matches the key" did not name the key file."""
        other = self.ca.issue("other-uri-leaf", "/CN=other.tactest")
        code, out = self.parse(self.uri(other[0]), self.ca.server[1])
        self.assertEqual(code, 78, out)
        self.assertIn('tls cert-file: no certificate from the URI matches the key of tls key-file "%s"' % self.ca.server[1], out)

    def test_key_of_a_certificate_uri_without_a_key_file(self):
        """Without "tls key-file", the key comes from the "tls cert-file" URI; the message named "tls key-file"."""
        code, out = parse_realm(self.ca, tls_realm(cert=self.uri(self.ca.server[0]), passphrase="1234"))
        self.assertEqual(code, 78, out)
        self.assertIn("realm default: tls cert-file: key not found", out)
        self.assertNotIn("tls key-file", out)

    def test_wrong_pin_for_the_key_is_logged(self):
        """load_key_from_token() skipped the failed OSSL_STORE_load() and logged only "Key not found"."""
        code, out = self.parse(self.ca.server[0], self.uri(self.ca.server[1]), passphrase="4321", options=("-d", "2", "-D"))
        self.assertEqual(code, 78, out[-500:])
        self.assertIn("OSSL_STORE_load()", out)

    def test_key_after_unreadable_objects(self):
        """A failed OSSL_STORE_load() is logged once per key load, and the loop reads on: the next object can be the key."""
        bad_then_key = self.ca.path("bad-then-key.pem")
        bad = "-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----\n"
        with open(self.ca.server[1]) as key, open(bad_then_key, "w") as out:
            out.write(bad + bad + key.read())
        code, out = self.parse(self.ca.server[0], self.uri(bad_then_key), options=("-d", "2", "-D"))
        self.assertEqual(code, 0, out[-500:])
        self.assertEqual(out.count("OSSL_STORE_load()"), 2, out[-800:])     # the key of the TLS and of the DTLS context

    def unreadable_then(self, name, path):
        """A token file: two objects that do not decode, then the objects of path."""
        bad = "-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----\n"
        with open(path) as f, open(self.ca.path(name), "w") as out:
            out.write(bad + bad + f.read())
        return self.uri(self.ca.path(name))

    def test_certificate_after_unreadable_objects(self):
        """load_chain_from_token() stopped at an object that did not load, and logged no reason."""
        cert = self.unreadable_then("bad-then-cert.pem", self.ca.server[0])
        code, out = self.parse(cert, self.ca.server[1], options=("-d", "2", "-D"))
        self.assertEqual(code, 0, out[-500:])
        self.assertEqual(out.count("tls cert-file: OSSL_STORE_load()"), 2, out[-800:])    # the TLS and the DTLS context

    def test_ca_after_unreadable_objects(self):
        ca = self.unreadable_then("bad-then-ca.pem", self.ca.cert)
        code, out = self.parse(self.ca.server[0], self.ca.server[1], ca=ca, options=("-d", "2", "-D"))
        self.assertEqual(code, 0, out[-500:])
        self.assertEqual(out.count("tls ca-file: OSSL_STORE_load()"), 2, out[-800:])
        self.assertTrue(self.handshake(self.ca.server[0], self.ca.server[1], ca=ca))

    def test_error_of_an_object_after_the_ca_is_not_reported_for_the_key(self):
        """Only the first object that did not load was read off the OpenSSL queue, so the key error showed the reason of the second."""
        bad = "-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----\n"
        ca = self.ca.path("ca-then-bad.pem")
        with open(self.ca.cert) as f, open(ca, "w") as out:
            out.write(f.read() + bad + bad)
        code, out = parse_realm(self.ca, tls_realm(cert=self.ca.server[0], key="/nonexistent/server.key", ca=self.uri(ca),
                                                   passphrase="1234"))
        self.assertEqual(code, 78, out[-500:])
        line = [l for l in out.splitlines() if 'tls key-file "/nonexistent/server.key"' in l]
        self.assertEqual(len(line), 1, out[-800:])
        self.assertIn("No such file or directory", line[0])

    def test_ca_uri_with_the_same_certificate_twice(self):
        """X509_STORE_add_cert() returns 1 for a certificate that is already in the store."""
        twice = self.ca.path("ca-twice.pem")
        with open(self.ca.cert) as f, open(twice, "w") as out:
            out.write(f.read() * 2)
        self.assertTrue(self.handshake(self.ca.server[0], self.ca.server[1], ca=self.uri(twice)))

    def weak_certificate(self):
        """A CA certificate with an RSA key of 1024 bits: the security level 2 of ssl_init() refuses it in a chain."""
        crt, key = self.ca.path("rsa1024.crt"), self.ca.path("rsa1024.key")
        if not os.path.exists(crt):
            subprocess.run(["openssl", "req", "-x509", "-batch", "-newkey", "rsa:1024", "-nodes", "-keyout", key,
                            "-subj", "/O=tactest/CN=rsa1024", "-days", "2", "-out", crt],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        return crt

    def test_refused_chain_certificate_is_a_tls_setup_error(self):
        """ssl_init() logged a refused chain certificate of a URI and went on, so the server sent an incomplete chain."""
        with_weak = self.ca.path("server-and-rsa1024.crt")
        with open(with_weak, "w") as f:
            f.write(open(self.ca.server[0]).read() + open(self.weak_certificate()).read())
        for name, kw in (("tls cert-chain", dict(cert=self.uri(self.ca.server[0]), chain=self.uri(self.weak_certificate()))),
                         ("tls cert-file", dict(cert=self.uri(with_weak)))):
            with self.subTest(directive=name):
                code, out = self.parse(key=self.uri(self.ca.server[1]), **kw)
                self.assertEqual(code, 78, out[-500:])
                self.assertIn("%s: SSL_CTX_add1_chain_cert: " % name, out)
                self.assertIn("ca key too small", out)

    def test_refused_chain_certificate_of_a_file(self):
        """Control: add_intermediates_from_pem() already made a refused certificate of a file a TLS setup error."""
        code, out = self.parse(self.ca.server[0], self.ca.server[1], chain=self.weak_certificate())
        self.assertEqual(code, 78, out[-500:])
        self.assertIn("tls cert-chain", out)
        self.assertIn("ca key too small", out)

    def test_worker_with_a_refused_chain_certificate_has_no_certificate_tls(self):
        body = tls_realm(cert=self.uri(self.ca.server[0]), key=self.uri(self.ca.server[1]),
                         chain=self.uri(self.weak_certificate()), ca=self.ca.cert, passphrase="1234")
        d = self.start_daemon(body + POLICY, listen={"tls": "tls = yes"}, debug=TlsSetupError.DEBUG_NET)
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        self.assertRefused(lambda: self.connect_tls(daemon=d))
        with open(d.stderr_path) as f:
            log = f.read()
        self.assertIn("tls cert-chain: SSL_CTX_add1_chain_cert: ", log)
        self.assertIn("realm default has no certificate TLS after a TLS setup error", log)

    def test_error_of_a_certificate_uri_is_not_reported_for_the_next_realm(self):
        """After "no certificate from the URI matches the key", the key check errors stayed in the OpenSSL queue for the next realm."""
        other = self.ca.issue("other-leaf", "/CN=other.tactest")
        body = (tls_realm(cert=self.uri(other[0]), key=self.uri(self.ca.server[1]), passphrase="1234")
                + "\trealm child {\n\t" + tls_realm(cert=self.ca.server[0], key="/nonexistent/child.key") + "\t}\n" + POLICY)
        d = self.start_daemon(body, debug=TlsSetupError.DEBUG_NET)
        with d.connect() as c:  # a worker that answers has completed the realm setup
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:
            log = f.read()
        self.assertIn("realm default: tls cert-file: no certificate from the URI matches the key", log)
        line = [l for l in log.splitlines() if 'realm child: tls key-file "/nonexistent/child.key"' in l]
        self.assertEqual(len(line), 1, log[-2000:])
        self.assertIn("No such file or directory", line[0])

    def test_chain_after_unreadable_objects(self):
        sub, leaf = self.sub_ca()
        self.assertTrue(self.handshake(leaf[0], leaf[1], chain=self.unreadable_then("bad-then-sub.pem", sub[0])))

    def test_key_uri_in_the_log_without_its_pin(self):
        """A key URI that does not open is not logged: it can hold a "pin-value", as a query attribute (RFC 7512) or as
        a path attribute (as in sample/democa/softhsm2-demo.sh), in any case and after any separator."""
        for suffix in ("?pin-value=s3cr3tpin", ";pin-value=s3cr3tpin;type=private", "?pin-value=s3cr3tpin&module-name=x",
                       "?pin-value=s3cr;3tpin", "?pin-value=s3cr?3tpin", ";pin-value=s3cr&3tpin", ";type=private&pin-value=s3cr3tpin",
                       "?PIN-VALUE=s3cr3tpin"):
            with self.subTest(suffix=suffix):
                uri = self.uri(self.ca.path("no-such.key")) + suffix
                code, out = self.parse(self.ca.server[0], uri, options=("-d", "2", "-D"))    # "-d 1" traces the configuration
                self.assertEqual(code, 78, out[-500:])
                self.assertIn("OSSL_STORE_open()", out)
                self.assertNotIn("3tpin", out)

    def test_uri_that_does_not_load_is_not_printed(self):
        """A "pkcs11:" URI can hold a "pin-value": no message prints it, in any case of the scheme (RFC 3986 3.1).

        ssl_init() took "PKCS11:" for a file name, and the message printed the URI with the PIN.
        """
        for directive, name in (("key", "tls key-file"), ("cert", "tls cert-file"), ("ca", "tls ca-file"),
                                ("chain", "tls cert-chain")):
            for scheme, sep in (("PKCS11:", ";"), ("pkcs11:", "?"), ("Pkcs11:", "?")):
                with self.subTest(directive=directive, scheme=scheme):
                    kw = dict(cert=self.ca.server[0], key=self.ca.server[1])
                    kw[directive] = scheme + self.ca.path("no-such.pem") + sep + "pin-value=SECRETPIN"
                    code, out = self.parse(**kw)
                    self.assertEqual(code, 78, out[-500:])
                    self.assertIn(name, out)
                    self.assertNotIn("SECRETPIN", out)

    def test_key_uri_with_a_certificate_file(self):
        """The certificate from a file, the key from the URI: ssl_init() did not use the key of the URI."""
        self.assertTrue(self.handshake(self.ca.server[0], self.uri(self.ca.server[1])))

    def test_realm_with_uris_only(self):
        """complete_realm() made the TLS contexts only for "tls cert-file" or "tls key-file"."""
        self.assertTrue(self.handshake(self.uri(self.ca.server[0]), self.uri(self.ca.server[1])))

    def sub_ca(self):
        """(intermediate CA, server certificate it signed); the client trusts only the root."""
        sub = self.ca.issue("sub", "/O=tactest/CN=tactest sub", ca=True)
        leaf = self.ca.issue("leaf", "/O=tactest/CN=localhost", server=True, issuer=sub,
                             san="IP:127.0.0.1, IP:::1, DNS:localhost")
        return sub, leaf

    def test_certificate_uri_with_a_key_file(self):
        """ssl_init() looked for the leaf with the key of a key URI only, and found none for a key file."""
        self.assertTrue(self.handshake(self.uri(self.ca.server[0]), self.ca.server[1]))

    def test_certificate_uri_with_a_chain_file(self):
        """ssl_init() did not read "tls cert-chain" as a file if "tls cert-file" was a URI."""
        sub, leaf = self.sub_ca()
        self.assertTrue(self.handshake(self.uri(leaf[0]), self.uri(leaf[1]), chain=sub[0]))

    def test_certificate_file_with_a_chain_uri(self):
        """ssl_init() read "tls cert-chain" as a PEM file if "tls cert-file" was a file."""
        sub, leaf = self.sub_ca()
        der = self.ca.path("sub.der")   # a token object, not a PEM file
        tls._openssl("x509", "-in", sub[0], "-outform", "DER", "-out", der)
        self.assertTrue(self.handshake(leaf[0], leaf[1], chain=self.uri(der)))

    def test_ca_uri_with_an_encrypted_key_file(self):
        """A "pkcs11:" URI turned off the PEM passphrase callback, also for the key file."""
        key = self.ca.path("server-enc.key")
        tls._openssl("pkey", "-in", self.ca.server[1], "-aes256", "-passout", "pass:1234", "-out", key)
        self.assertTrue(self.handshake(self.ca.server[0], key, ca=self.uri(self.ca.cert)))

    def test_refused_certificate_uri_is_reported_at_the_leaf(self):
        """ssl_init() did not check SSL_CTX_use_certificate(), and the error came from SSL_CTX_build_cert_chain()."""
        crt, key = self.ca.issue("rsa1024-leaf", "/O=tactest/CN=localhost", server=True, rsa_bits=1024)
        both = self.ca.path("root-and-rsa1024-leaf.crt")   # the root first: its key check fails before the leaf
        with open(both, "w") as f:
            f.write(open(self.ca.cert).read() + open(crt).read())
        code, out = self.parse(self.uri(both), self.uri(key), options=("-d", "1", "-D"))
        self.assertEqual(code, 78, out[-500:])
        self.assertIn("SSL_CTX_use_certificate:", out[-500:])
        self.assertIn("ee key too small", out[-500:])


class CertificateChainFile(TlsTestCase):
    """"tls cert-chain" with the intermediate CA of the server certificate; the client trusts only the root."""

    BODY = None
    CLIENTS = {"certnas": "/CN=certnas.tactest"}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sub = cls.ca.issue("sub", "/O=tactest/CN=tactest sub", ca=True)
        cls.leaf = cls.ca.issue("leaf", "/O=tactest/CN=localhost", server=True, issuer=cls.sub,
                                san="IP:127.0.0.1, IP:::1, DNS:localhost")

    def test_chain_file_with_the_intermediate(self):
        d = self.start_daemon(tls_realm(cert=self.leaf[0], key=self.leaf[1], chain=self.sub[0], ca=self.ca.cert) + POLICY,
                              listen={"tls": "tls = yes"})
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)

    def test_malformed_certificate_after_the_intermediate_is_a_configuration_error(self):
        """add_intermediates_from_pem() took a PEM error after the first certificate as the end of the file."""
        chain = self.ca.path("bad-chain.pem")
        with open(self.sub[0]) as f, open(chain, "w") as out:
            out.write(f.read() + "-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----\n")
        code, out = parse_realm(self.ca, tls_realm(cert=self.leaf[0], key=self.leaf[1], chain=chain))
        self.assertEqual(code, 78, out)

    def test_chain_without_a_certificate_in_the_realm_is_a_configuration_error(self):
        """A realm that inherits the SSL_CTX of its parent never reads its own "tls cert-chain"."""
        body = tls_realm(cert=self.leaf[0], key=self.leaf[1]) + "\trealm child {\n\t" + tls_realm(chain=self.sub[0]) + "\t}\n"
        code, out = parse_realm(self.ca, body, options=("-d", "1", "-D"))
        self.assertEqual(code, 78, out[-500:])
        self.assertIn('realm child: "tls cert-chain" needs "tls cert-file" in the same realm', out)

    def test_configuration_errors_of_tls_are_printed_without_debug(self):
        """"-P" printed the reason of a TLS configuration error with "-d ... -D" or on a tty only, not through a pipe."""
        missing = self.ca.path("missing")
        for body, reason in ((tls_realm(cert=missing + ".crt", key=missing + ".key"), "SSL_CTX_use_PrivateKey_file"),
                             (tls_realm(chain=self.sub[0]), '"tls cert-chain" needs "tls cert-file" in the same realm')):
            with self.subTest(reason=reason):
                code, out = parse_realm(self.ca, body)
                self.assertEqual(code, 78, out[-500:])
                self.assertIn(reason, out)


class TlsSetupError(TlsTestCase):
    """A TLS file that does not load is a configuration error (upstream PR 436).

    The message of "-P" had no realm, no directive and no file name. A
    start bound the listeners, and spawnd started a new worker each time
    the last one exited in ssl_init(), so also plain TACACS+ failed. Now a
    worker logs the error and has no TLS for the realm.
    """

    BODY = None
    CLIENTS = {"certnas": "/CN=certnas.tactest"}
    MISSING = dict(cert="/nonexistent/server.crt", key="/nonexistent/server.key")
    MISSING_KEY = 'realm default: tls key-file "/nonexistent/server.key"'
    LISTEN = {"tls": "tls = yes"}
    DEBUG_NET = 1 << 14     # the messages of the start go to syslog, and with a debug mask also to stderr

    def test_parse_only_prints_a_missing_key_file(self):
        code, out = parse_realm(self.ca, tls_realm(**self.MISSING))
        self.assertEqual(code, 78, out)
        self.assertIn(self.MISSING_KEY, out)
        self.assertIn("No such file or directory", out)

    def test_parse_only_prints_a_missing_certificate_file(self):
        code, out = parse_realm(self.ca, tls_realm(cert="/nonexistent/server.crt", key=self.ca.server[1]))
        self.assertEqual(code, 78, out)
        self.assertIn('realm default: tls cert-file "/nonexistent/server.crt"', out)
        self.assertIn("No such file or directory", out)

    def test_parse_only_prints_a_missing_key_file_with_debug_output(self):
        """With "-d" and no terminal, report() sent the error to syslog only."""
        code, out = parse_realm(self.ca, tls_realm(**self.MISSING), options=("-d", "2"))
        self.assertEqual(code, 78, out)
        self.assertEqual(out.count(self.MISSING_KEY), 1, out)

    def test_parse_only_prints_an_error_with_syslog_default_deny(self):
        """report_flag_set() dropped the error before the "-P" output: no debug output and no syslog."""
        code, out = parse_realm(self.ca, "\tsyslog default = deny\n" + tls_realm(**self.MISSING))
        self.assertEqual(code, 78, out)
        self.assertIn(self.MISSING_KEY, out)

    def test_parse_only_names_the_certificate_file_that_holds_the_key(self):
        """Without "tls key-file", the key comes from "tls cert-file"; the message named "tls key-file"."""
        code, out = parse_realm(self.ca, tls_realm(cert="/nonexistent/server.pem"))
        self.assertEqual(code, 78, out)
        self.assertIn('realm default: tls cert-file "/nonexistent/server.pem"', out)
        self.assertNotIn("tls key-file", out)

    def test_parse_only_names_the_files_of_a_key_that_does_not_match(self):
        """SSL_CTX_check_private_key(): the message named the directives, not the files."""
        other = self.ca.issue("other-key", "/CN=other.tactest")
        code, out = parse_realm(self.ca, tls_realm(cert=self.ca.server[0], key=other[1]))
        self.assertEqual(code, 78, out)
        self.assertIn('realm default: tls cert-file "%s" and tls key-file "%s": SSL_CTX_check_private_key: ' % (self.ca.server[0], other[1]),
                      out)

    def test_parse_only_prints_the_reason_without_the_legacy_provider(self):
        """main() loads the "legacy" provider if it can; its error stayed in the OpenSSL queue for the first TLS message."""
        empty = self.ca.path("no-modules")
        os.makedirs(empty, exist_ok=True)
        old = os.environ.get("OPENSSL_MODULES")
        os.environ["OPENSSL_MODULES"] = empty
        try:
            code, out = parse_realm(self.ca, tls_realm(**self.MISSING))
        finally:
            if old is None:
                del os.environ["OPENSSL_MODULES"]
            else:
                os.environ["OPENSSL_MODULES"] = old
        self.assertEqual(code, 78, out)
        line = [l for l in out.splitlines() if self.MISSING_KEY in l]
        self.assertEqual(len(line), 1, out[-800:])
        self.assertIn("No such file or directory", line[0])

    def test_parse_only_names_a_key_file_without_a_certificate(self):
        code, out = parse_realm(self.ca, tls_realm(key=self.ca.server[1]))
        self.assertEqual(code, 78, out)
        self.assertIn('realm default: tls key-file "%s": SSL_CTX_check_private_key: ' % self.ca.server[1], out)

    def test_parse_only_prints_the_reason_after_a_long_cipher_list(self):
        """The message had a buffer of PATH_MAX + 1024 bytes, so a long value cut off the OpenSSL reason."""
        ciphers = ":".join("NOSUCH%04d" % i for i in range(600))
        code, out = parse_realm(self.ca, tls_realm(cert=self.ca.server[0], key=self.ca.server[1]) + '\ttls ciphers = "%s"\n' % ciphers)
        self.assertEqual(code, 78, out[-500:])
        self.assertIn("SSL_CTX_set_cipher_list: error:", out)
        self.assertIn("no cipher match", out)

    def test_parse_only_prints_a_certificate_file_that_is_not_pem(self):
        crt = self.ca.path("not-pem.crt")
        with open(crt, "w") as f:
            f.write("not a certificate\n")
        code, out = parse_realm(self.ca, tls_realm(cert=crt, key=self.ca.server[1]))
        self.assertEqual(code, 78, out)
        self.assertIn('realm default: tls cert-file "%s"' % crt, out)
        self.assertIn("no start line", out)

    def assertPlainTacacsOnly(self, d, key_file):
        """PAP on the plain listener passes, TLS is refused, and the worker logged the error once."""
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        self.assertRefused(lambda: self.connect_tls(None, daemon=d))
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:
            log = f.read()
        self.assertEqual(log.count('realm default: tls key-file "%s"' % key_file), 1, log[-2000:])
        self.assertIn("realm default has no certificate TLS after a TLS setup error", log)

    def test_start_with_a_missing_key_file_serves_plain_tacacs(self):
        d = self.start_daemon(tls_realm(**self.MISSING) + POLICY, listen=self.LISTEN, debug=self.DEBUG_NET)
        workers = d.workers()
        self.assertPlainTacacsOnly(d, self.MISSING["key"])
        self.assertEqual(d.workers(), workers, "the worker was replaced")

    @unittest.skipUnless(LINUX, "the workers are found through /proc")
    def test_new_worker_after_the_key_file_went_away_serves_plain_tacacs(self):
        key = self.ca.path("worker.key")
        shutil.copy(self.ca.server[1], key)
        d = self.start_daemon(tls_realm(cert=self.ca.server[0], key=key, ca=self.ca.cert) + POLICY, check=False,
                              listen=self.LISTEN, debug=self.DEBUG_NET)
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)    # the worker has read the key
        os.unlink(key)
        old = d.workers()
        for pid in old:
            os.kill(pid, signal.SIGKILL)
        deadline = time.monotonic() + 10
        while True:     # a connection makes spawnd start a new worker, once it saw the old one go
            try:
                with d.connect(timeout=2.0) as c:
                    if c.pap("alice", "alicepw").status_name == "PASS":
                        break
            except (OSError, tacacs.Closed, tacacs.ProtocolError):
                pass
            self.assertLess(time.monotonic(), deadline, "no new worker that serves plain TACACS+\n" + d.stderr_tail())
            select.select([], [], [], 0.1)
        self.assertPlainTacacsOnly(d, key)
        self.assertIsNone(d.proc.poll())
        self.assertFalse(set(d.workers()) & set(old))

    def test_parse_only_does_not_print_a_uri_in_a_cipher_list(self):
        """A "pkcs11:" key URI in the wrong directive: the message printed it with its "pin-value"."""
        uri = "PKCS11:token=a;object=b;pin-value=SECRETPIN"
        for directive, value in (("ciphers", uri), ("cipher-suites", uri), ("ciphers", "NOSUCH:" + uri),
                                 ("cipher-suites", "TLS_NOSUCH:" + uri)):
            with self.subTest(directive=directive, value=value):
                body = tls_realm(cert=self.ca.server[0], key=self.ca.server[1]) + '\ttls %s = "%s"\n' % (directive, value)
                code, out = parse_realm(self.ca, body)
                self.assertEqual(code, 78, out)
                self.assertIn("tls %s" % directive, out)
                self.assertNotIn("SECRETPIN", out)

    def test_error_of_one_realm_is_not_reported_for_the_next(self):
        """tls_error() left the other errors of a realm in the OpenSSL queue, and the next realm reported them."""
        empty = self.ca.path("empty.key")
        open(empty, "w").close()
        body = (tls_realm(cert=self.ca.server[0], key=empty)
                + "\trealm child {\n\t" + tls_realm(cert=self.ca.server[0], key="/nonexistent/child.key") + "\t}\n" + POLICY)
        d = self.start_daemon(body, debug=self.DEBUG_NET)
        with d.connect() as c:  # a worker that answers has completed the realm setup
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:
            line = [l for l in f if 'realm child: tls key-file "/nonexistent/child.key"' in l]
        self.assertEqual(len(line), 1, line)
        self.assertIn("No such file or directory", line[0])

    def test_psk_after_a_certificate_error(self):
        """A certificate error turns off certificate TLS for the realm; TLS-PSK has a context of its own."""
        d = self.start_daemon(tls_realm(ca=self.ca.cert, **self.MISSING) + PSK + policy(("psknas", "localhost")), debug=self.DEBUG_NET,
                              listen={"tls": "tls = yes", "psk": "tls = yes tls psk = yes"})
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertTrue(self.connect(daemon=d, sock=sock, timeout=10.0).pap("alice", "alicepw").ok)
        self.assertRefused(lambda: self.connect_tls(daemon=d))
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:     # the reason, not only "no TLS context"
            self.assertIn("realm default has no certificate TLS after a TLS setup error", f.read())

    def test_parse_only_refuses_a_psk_hint_that_openssl_refuses(self):
        """ssl_init() did not check SSL_CTX_use_psk_identity_hint(): OpenSSL refuses a hint of more than 256 bytes."""
        for length, code in ((256, 0), (257, 78)):
            with self.subTest(length=length):
                rc, out = parse_realm(self.ca, PSK + '\ttls psk hint = "%s"\n' % ("h" * length))
                self.assertEqual(rc, code, out[-500:])
                if code:
                    self.assertIn("tls psk hint: SSL_CTX_use_psk_identity_hint: ", out)
                    self.assertIn("data length too long", out)

    def test_worker_with_a_psk_hint_that_openssl_refuses_has_no_tls_psk(self):
        d = self.start_daemon(PSK + '\ttls psk hint = "%s"\n' % ("h" * 257) + policy(("psknas", "localhost")),
                              debug=self.DEBUG_NET, listen={"psk": "tls = yes tls psk = yes"})
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertRefused(lambda: self.connect(daemon=d, sock=sock, timeout=10.0))
        with open(d.stderr_path) as f:
            self.assertIn("tls psk hint: SSL_CTX_use_psk_identity_hint: ", f.read())

    def test_psk_listener_after_a_psk_setup_error_takes_no_certificate(self):
        """A TLS-PSK listener of a realm whose TLS-PSK setup failed must not take a certificate client instead."""
        child = ('\trealm child {\n' + PSK.replace("\ttls cipher-suites = TLS_AES_128_GCM_SHA256\n", "")
                 + '\t\ttls psk hint = "%s"\n\t\tdevice lo { address = 127.0.0.0/8 }\n\t}\n' % ("h" * 257))
        body = tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert) + child + POLICY
        d = self.start_daemon(body, listen={"psk": "tls = yes tls psk = yes realm = child"}, debug=self.DEBUG_NET)
        self.assertRefused(lambda: self.connect_tls(daemon=d, listener="psk"))
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertRefused(lambda: self.connect(daemon=d, sock=sock, timeout=10.0))

    @unittest.skipUnless(LINUX, "file descriptors through /proc")
    def test_dtls_psk_after_a_psk_setup_error_keeps_the_least_recently_used_connection(self):
        """The worker took a DTLS-PSK datagram as a connection before the refusal, and "last-recently-used limit" closed the oldest one."""
        if not tls.dtls_client_available():
            self.skipTest("openssl s_client has no DTLS")
        body = PSK + '\ttls psk hint = "%s"\n' % ("h" * 257) + RADIUS_DEVICES + RADSEC + "\tlast-recently-used limit = 1\n"
        d = self.start_daemon(body, udp=True, listen={"auto": "protocol = UDP tls = auto tls psk = yes"}, debug=self.DEBUG_NET)
        c = self.connect(daemon=d)
        c.pap("alice", "alicepw")      # the worker has the connection
        sock = tls.SClientSocket((d.address, d.ports["auto"]), ["-dtls1_2", "-timeout", "-psk_identity", "psknas", "-psk", PSK_KEY],
                                 timeout=2.0)
        self.addCleanup(sock.close)
        try:
            self.assertEqual(sock.recv(1), b"")     # the worker drops it: s_client ends, or no answer
        except (socket.timeout, ConnectionError):
            pass
        self.assertFalse(c.closed(timeout=2.0), "a refused DTLS-PSK datagram evicted the TACACS+ connection")
        self.assertTrue(c.pap("alice", "alicepw").status_name)

    def test_dtls_on_an_auto_detect_listener(self):
        """The RADIUS length check dropped the DTLS ClientHello, and the log had no refusal."""
        if not tls.dtls_client_available():
            self.skipTest("openssl s_client has no DTLS")
        body = tls_realm(**self.MISSING) + RADIUS_DEVICES + RADSEC
        d = self.start_daemon(body, udp=True, listen={"dtls": "protocol = UDP tls = auto"}, debug=self.DEBUG_NET)
        plain = self.radius("radsecret", daemon=d, listener="dtls", source="127.0.0.9")
        self.assertEqual(plain.access_request("alice", "alicepw", message_authenticator=True).code_name, "Access-Accept")
        sock = tls.DtlsSocket((d.address, d.ports["dtls"]), self.ca.cert, self.certs["certnas"], timeout=2.0)
        self.addCleanup(sock.close)
        with self.assertRaises((socket.timeout, ConnectionError)):     # the worker still drops it
            sock.recv(1)
        text = "DTLS detected but realm default has no certificate TLS after a TLS setup error"
        deadline = time.monotonic() + 10
        while True:     # s_client sends the ClientHello when it starts
            with open(d.stderr_path) as f:
                if text in f.read():
                    break
            self.assertLess(time.monotonic(), deadline, "%r not logged\n%s" % (text, d.stderr_tail()))
            select.select([], [], [], 0.1)

    def test_sni_child_of_a_realm_with_a_certificate_error(self):
        """The manual: the realm of the listener refuses the connection before the SNI selects the child realm."""
        child = tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert)
        body = (tls_realm(**self.MISSING) + "\ttls sni required = yes\n\ttls sni = localhost\n"
                + "\trealm child {\n\t\ttls sni = child.tactest\n" + child + "\t}\n" + POLICY)
        d = self.start_daemon(body, listen=self.LISTEN, debug=self.DEBUG_NET)
        ctx = self.context("certnas")
        ctx.check_hostname = False      # the server certificate has no name child.tactest
        self.assertRefused(lambda: self.connect(daemon=d, listener="tls", tls=ctx, server_hostname="child.tactest", timeout=10.0))
        with d.connect() as c:
            self.assertEqual(c.pap("alice", "alicepw").status_name, "PASS")
        with open(d.stderr_path) as f:
            self.assertIn("realm default has no certificate TLS after a TLS setup error", f.read())

    def test_child_realm_without_a_certificate_of_its_own(self):
        """The manual: such a child realm takes the missing certificate context of its parent.

        The child did not take the TLS setup error of its parent, and the refusal said "isn't configured suitably".
        """
        device = "\t\tdevice child { address = 127.0.0.0/8 }\n"
        for realm, body in (("child", "\trealm child {\n" + device + "\t}\n"),
                            ("grandchild", "\trealm child {\n\trealm grandchild {\n" + device + "\t}\n\t}\n")):
            with self.subTest(realm=realm):
                d = self.start_daemon(tls_realm(**self.MISSING) + body + POLICY,
                                      listen={"child": "tls = yes realm = " + realm}, debug=self.DEBUG_NET)
                self.assertRefused(lambda: self.connect_tls(daemon=d, listener="child"))
                with open(d.stderr_path) as f:
                    log = f.read()
                self.assertIn("realm %s has no certificate TLS after a TLS setup error" % realm, log)
                self.assertNotIn("isn't configured suitably", log)

    def test_child_realm_with_a_ca_file_that_does_not_load(self):
        """A child with a tls ca-file of its own does not fall back to the contexts of its parent."""
        child = '\trealm child {\n\t\ttls ca-file = "/nonexistent/child-ca.pem"\n\t}\n'
        d = self.start_daemon(tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert) + child + POLICY,
                              listen={"tls": "tls = yes", "child": "tls = yes realm = child"}, debug=self.DEBUG_NET)
        self.assertRefused(lambda: self.connect_tls(daemon=d, listener="child"))
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)
        with open(d.stderr_path) as f:
            log = f.read()
        self.assertIn('realm child: tls ca-file "/nonexistent/child-ca.pem": SSL_CTX_load_verify_locations: ', log)
        self.assertIn("realm child has no certificate TLS after a TLS setup error", log)

    def test_target_realm_of_a_device(self):
        """The manual: a device whose target-realm has a TLS setup error has no certificate TLS on another listener."""
        broken = "\trealm broken {\n\t" + tls_realm(**self.MISSING) + "\t\tdevice nas66 { address = 127.0.0.66 }\n\t}\n"
        body = (tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert) + broken
                + "\tdevice to-broken {\n\t\taddress = 127.0.0.66\n\t\ttarget-realm = broken\n\t}\n" + POLICY)
        d = self.start_daemon(body, listen=self.LISTEN, debug=self.DEBUG_NET)
        self.assertRefused(lambda: self.connect_tls(daemon=d, source="127.0.0.66"))
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)
        with open(d.stderr_path) as f:
            self.assertIn("realm broken has no certificate TLS after a TLS setup error", f.read())

    def test_device_with_a_target_realm_without_an_error(self):
        """The manual: the worker assigns the connection to the target-realm of the device before the handshake."""
        good = "\trealm good {\n\t" + tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert)
        body = (tls_realm(**self.MISSING) + good + "\t\tdevice nas66 { address = 127.0.0.66 }\n\t}\n"
                + "\tdevice to-good {\n\t\taddress = 127.0.0.66\n\t\ttarget-realm = good\n\t}\n" + POLICY)
        d = self.start_daemon(body, listen=self.LISTEN, debug=self.DEBUG_NET)
        self.assertTrue(self.connect_tls(daemon=d, source="127.0.0.66").pap("alice", "alicepw").ok)
        self.assertRefused(lambda: self.connect_tls(daemon=d))

    def test_sni_selects_a_child_realm_with_a_certificate_error(self):
        """The manual: the SNI assigns the connection to the child realm during the handshake, which ends with an alert."""
        child = "\trealm child {\n\t\ttls sni = child.tactest\n\t" + tls_realm(**self.MISSING) + "\t}\n"
        body = (tls_realm(cert=self.ca.server[0], key=self.ca.server[1], ca=self.ca.cert)
                + "\ttls sni required = yes\n\ttls sni = localhost\n" + child + POLICY)
        d = self.start_daemon(body, listen=self.LISTEN, debug=self.DEBUG_NET)
        ctx = self.context("certnas")
        ctx.check_hostname = False      # the server certificate has no name child.tactest
        with self.assertRaises(ssl.SSLError) as cm:
            self.connect(daemon=d, listener="tls", tls=ctx, server_hostname="child.tactest", timeout=10.0)
        self.assertEqual(cm.exception.reason, "TLSV1_UNRECOGNIZED_NAME", cm.exception)
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)


class CipherSecurityLevel(TlsTestCase):
    """"@SECLEVEL" in tls ciphers; the server key is EC P-256, 128 bits."""

    BODY = None
    CLIENTS = {}

    def parse(self, ciphers):
        body = tls_realm(cert=self.ca.server[0], key=self.ca.server[1]) + '\ttls ciphers = "%s"\n' % ciphers
        code, out = parse_realm(self.ca, body, options=("-d", "1", "-D"))
        return code, out[-500:]

    def test_higher_security_level_is_kept(self):
        """ssl_init() set security level 2 after the cipher list, and so replaced the level of the list."""
        code, out = self.parse("DEFAULT:@SECLEVEL=4")     # level 4 needs 192 bits
        self.assertEqual(code, 78, out)
        self.assertIn("ee key too small", out)

    def test_rejected_cipher_list_is_a_configuration_error(self):
        """SSL_CTX_set_cipher_list() failed after "@SECLEVEL=0" took effect, and ssl_init() went on at level 0."""
        code, out = self.parse("NO-SUCH-CIPHER:@SECLEVEL=0")
        self.assertEqual(code, 78, out)
        self.assertIn("SSL_CTX_set_cipher_list", out)

    def test_level_of_the_list_accepts_the_key(self):
        code, out = self.parse("DEFAULT:@SECLEVEL=3")
        self.assertEqual(code, 0, out)


class PeerCertCnAddress(TlsTestCase):
    """An IP address as the CN of a client certificate selects a device only if it is the peer's address."""

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + """
	device xr {
		address = 127.0.0.65
		key = xrkey
	}
""" + policy(("xr", "localhost"))
    CLIENTS = {"xr_cn": "/CN=127.0.0.65"}

    def device(self, source):
        return self.device_and_transport(self.connect_tls("xr_cn", source=source))["tactest-device"]

    def test_cn_address_of_the_peer(self):
        self.assertEqual(self.device("127.0.0.65"), "xr")

    def test_cn_address_of_another_device_selects_nothing(self):
        self.assertEqual(self.device("127.0.0.9"), "localhost")


class PipeLogAfterReject(TlsTestCase):
    """#299: after a refused TLS handshake, a pipe log destination of the worker got no more records.

    The CONN-REJECT record queues the pipe for writing after the client
    socket, then the socket is closed. epoll_io_close() dropped the last
    entry of the pending change list instead of the socket's: the pipe was
    never armed for writing again, and every later record stayed in its
    buffer. A file destination doesn't go through that list.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + """
	log connpipe { destination = "|exec cat >> '$tmp/connpipe.log'" }
	connection log = connpipe
""" + POLICY

    def test_issue299_pipe_log_after_a_refused_handshake(self):
        other = tls.CA("other-ca")
        self.addCleanup(other.remove)
        with self.assertRaises(ssl.SSLError):
            self.connect(listener="tls", tls=other.context(), server_hostname="localhost", timeout=10.0)
        c = self.connect()
        port = c.sock.getsockname()[1]
        self.assertTrue(c.pap("alice", "alicepw").ok)
        c.close()
        text = self.wait_log("connpipe", "stop\ttcp\t127.0.0.1\t%d\t" % port)
        self.assertIn("reject\ttcp\t127.0.0.1\t", text)


class AkiWithoutKeyIdentifier(TlsTestCase):
    """A client certificate whose AuthorityKeyIdentifier has no keyIdentifier crashed the worker.

    accept_control_tls() reads aki->keyid without a NULL check. An
    AuthorityKeyIdentifier that carries only authorityCertIssuer and
    authorityCertSerialNumber (OpenSSL "authorityKeyIdentifier =
    issuer:always") leaves keyid NULL: the daemon dereferences it first
    when it records ${tls.peer.cert.aki}, and again, when "tls crl-dir"
    is set, while it builds the <crl-dir>/<AKI>/<serial> revocation path.
    A realm that trusts a CA it does not control and has crl-dir
    configured is hit by any peer certificate issued that way. A
    certificate with no AKI at all was already handled -- the revocation
    path falls back to an MD5 of the issuer DN -- and is kept here so
    that path stays covered.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + '\ttls crl-dir = "$tmp/crl"\n' + POLICY
    CLIENTS = {
        "keyid": "/CN=certnas.tactest",                              # a keyIdentifier (the working case)
        "issuer_serial": ("/CN=certnas.tactest", None, "issuer:always"),  # issuer + serial, keyid NULL
        "no_aki": ("/CN=certnas.tactest", None, None),              # no AuthorityKeyIdentifier at all
    }

    def selected(self, client):
        return self.device_and_transport(self.connect_tls(client=client))

    def test_aki_with_issuer_and_serial_only(self):
        """keyid NULL: the worker dereferenced it; the certificate must now be served normally."""
        self.assertEqual(self.selected("issuer_serial"), {"tactest-device": "certnas", "tactest-transport": "tls"})

    def test_no_authority_key_identifier(self):
        """No AKI: the revocation path uses the MD5 of the issuer DN; this always worked."""
        self.assertEqual(self.selected("no_aki"), {"tactest-device": "certnas", "tactest-transport": "tls"})

    def test_key_identifier_still_works(self):
        self.assertEqual(self.selected("keyid"), {"tactest-device": "certnas", "tactest-transport": "tls"})


class CrlDirPathBuffer(TlsTestCase):
    """With "tls crl-dir" the <crl-dir>/<AKI>/<serial> path is built per handshake; its buffers are too small on OpenSSL >= 4.1.

    accept_control_tls() sizes the AuthorityKeyIdentifier and serial
    parts of the path for the raw byte lengths on OpenSSL >= 4.1
    (aki_len = length + 2, serial_len = length) but then writes them as
    hex, which is twice as long. A 20-byte keyIdentifier writes 40
    characters into a 23-byte stack buffer (aki_txt), and the serial
    overruns crlfile the same way. AddressSanitizer reports the overflow
    of aki_txt at the first TLS handshake; without a sanitizer the stack
    or the resulting path is corrupted. The OpenSSL < 4.1 branch sizes
    both parts *2 and is correct, so a build against OpenSSL 3.x is not
    affected -- this test needs a daemon built against OpenSSL >= 4.1 to
    turn red.
    """

    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + '\ttls crl-dir = "$tmp/crl"\n' + POLICY

    def test_crl_dir_handshake_does_not_overflow(self):
        c = self.connect_tls()
        self.assertTrue(c.pap("alice", "alicepw").ok)
        self.assertEqual(self.device_and_transport(c),
                         {"tactest-device": "certnas", "tactest-transport": "tls"})


def _hkdf_expand_label(secret, label, context, length=32):
    """RFC 8446 7.1 HKDF-Expand-Label with SHA-256, for at most one hash length."""
    full = b"tls13 " + label
    info = struct.pack("!HB", length, len(full)) + full + bytes([len(context)]) + context
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


def psk_ke_client_hello(identity, key, padding=0):
    """A TLS 1.3 ClientHello with an external PSK that offers only psk_ke (no (EC)DHE) and no key share.

    openssl s_client always offers psk_dhe_ke, so this one is built by
    hand; the binder follows RFC 8446 4.2.11.2 for TLS_AES_128_GCM_SHA256.
    """
    def ext(kind, data):
        return struct.pack("!HH", kind, len(data)) + data

    identities = struct.pack("!H", len(identity)) + identity + struct.pack("!I", 0)
    identities = struct.pack("!H", len(identities)) + identities
    binders_len = 2 + 1 + 32
    extensions = (ext(43, b"\x02\x03\x04")                        # supported_versions: TLS 1.3
                  + ext(13, b"\x00\x04\x04\x03\x08\x04")          # signature_algorithms
                  + ext(45, b"\x01\x00")                          # psk_key_exchange_modes: psk_ke only
                  + (ext(21, bytes(padding)) if padding else b""))  # padding, before pre_shared_key (the last one)
    psk_ext_len = len(identities) + binders_len
    extensions_len = len(extensions) + 4 + psk_ext_len
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x02\x13\x01" + b"\x01\x00"                  # TLS_AES_128_GCM_SHA256, no compression
            + struct.pack("!H", extensions_len) + extensions
            + struct.pack("!HH", 41, psk_ext_len) + identities)  # pre_shared_key, up to the binders
    length = len(body) + binders_len
    truncated = b"\x01" + length.to_bytes(3, "big") + body
    early = hmac.new(bytes(32), key, hashlib.sha256).digest()
    binder_key = _hkdf_expand_label(early, b"ext binder", hashlib.sha256(b"").digest())
    finished_key = _hkdf_expand_label(binder_key, b"finished", b"")
    binder = hmac.new(finished_key, hashlib.sha256(truncated).digest(), hashlib.sha256).digest()
    handshake = truncated + struct.pack("!HB", 33, 32) + binder
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def server_hello_extensions(sock):
    """The extension types of the ServerHello, or None if the server answers with an alert or closes."""
    data = b""
    while len(data) < 5 or len(data) < 5 + struct.unpack("!H", data[3:5])[0]:
        try:
            chunk = sock.recv(4096)
        except (ConnectionError, socket.timeout):
            return None
        if not chunk:
            return None
        data += chunk
    if data[0] != 22 or data[5] != 2:                             # not a handshake record with a ServerHello
        return None
    p = 5 + 4 + 2 + 32
    p += 1 + data[p]                                              # legacy_session_id_echo
    p += 2 + 1                                                    # cipher_suite, legacy_compression_method
    end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    found = []
    while p + 4 <= end:
        kind, size = struct.unpack("!HH", data[p:p + 4])
        found.append(kind)
        p += 4 + size
    return found


PSK_POLICY = policy(("psknas", "pskclear", "localhost"))


class PskIdentitySniffer(TlsTestCase):
    """accept_control_check_tls() reads the PSK identity of a ClientHello on a "tls = yes" listener of a realm with
    a certificate and PSKs, to select the PSK context."""

    BODY = None
    LISTEN = {"tls": "tls = yes"}
    PEEK = 5 + 16384        # the record header and the largest record (RFC 8446 5.1)

    def start(self, setting=""):
        return self.start_daemon(TLS_REALM % self.paths + PSK.replace("\ttls psk = yes\n", "\ttls psk = yes\n" + setting)
                                 + PSK_POLICY, listen=self.LISTEN)

    def psk_server_hello(self, data):
        d = self.start("\ttls psk key-exchange = auto\n")
        with socket.create_connection((d.address, d.ports["tls"]), timeout=10.0) as s:
            s.sendall(data)
            return server_hello_extensions(s)

    def test_psk_extension_at_the_end_of_the_peek(self):
        """A pre_shared_key extension at the end of a ClientHello of the size of the peek (one TLS record).

        get_tls13_hello_identifier() read the identities length (empty extension) and the identity length (empty
        identities vector) behind the received bytes, behind its buffer under ASan. The worker must go on.
        """
        d = self.start()

        def ext(kind, data):
            return struct.pack("!HH", kind, len(data)) + data

        head = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
        for name, psk in (("empty extension", b""), ("empty identities vector", b"\x00\x00")):
            with self.subTest(name):
                fixed = 5 + 4 + len(head) + 2 + 4 + 4 + len(psk)   # record, handshake, body, extensions length, 2 headers
                extensions = ext(21, bytes(self.PEEK - fixed)) + ext(41, psk)
                body = head + struct.pack("!H", len(extensions)) + extensions
                handshake = b"\x01" + len(body).to_bytes(3, "big") + body
                hello = b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake
                self.assertEqual(len(hello), self.PEEK)
                with socket.create_connection((d.address, d.ports["tls"]), timeout=5.0) as s:
                    s.sendall(hello)
                    server_hello_extensions(s)
                self.assertTrue(self.connect_tls(daemon=d, listener="tls").pap("alice", "alicepw").ok)

    def test_large_psk_client_hello(self):
        """openssl s_client 3.5 sends a PSK ClientHello of 1513 bytes (a post-quantum key share); the sniffer
        peeked at 1024 bytes and gave such a client the certificate context."""
        hello = psk_ke_client_hello(b"psknas", bytes.fromhex(PSK_KEY), padding=1400)
        self.assertGreater(len(hello), 1500)
        found = self.psk_server_hello(hello)
        self.assertIsNotNone(found, "no ServerHello")
        self.assertIn(41, found, "the server did not take the PSK")

    def test_psk_client_hello_followed_by_a_record(self):
        """A ChangeCipherSpec record (RFC 8446 D.4) in the same peek as the ClientHello: the sniffer wanted the
        peek to end with the ClientHello record."""
        hello = psk_ke_client_hello(b"psknas", bytes.fromhex(PSK_KEY))
        found = self.psk_server_hello(hello + b"\x14\x03\x03\x00\x01\x01")
        self.assertIsNotNone(found, "no ServerHello")
        self.assertIn(41, found, "the server did not take the PSK")


class PskKeyExchange(TlsTestCase):
    """A TLS 1.3 PSK session takes an (EC)DHE exchange unless "tls psk key-exchange" says otherwise.

    With psk_ke alone, the session keys come from the PSK only: whoever
    learns the PSK later decrypts every recorded session. RFC 9257 and
    the ANSSI TLS guide recommend psk_dhe_ke. The default accepted psk_ke
    as well (SSL_OP_ALLOW_NO_DHE_KEX), the same as "auto".
    """

    LISTEN = {"psk": "tls = yes tls psk = yes"}
    BODY = None
    CLIENTS = {}

    def server_extensions(self, setting=""):
        d = self.start_daemon(PSK.replace("\ttls psk = yes\n", "\ttls psk = yes\n" + setting) + PSK_POLICY,
                              listen=self.LISTEN)
        with socket.create_connection((d.address, d.ports["psk"]), timeout=10.0) as s:
            s.sendall(psk_ke_client_hello(b"psknas", bytes.fromhex(PSK_KEY)))
            return server_hello_extensions(s)

    def test_psk_ke_is_refused_by_default(self):
        self.assertIsNone(self.server_extensions())

    def test_psk_ke_is_refused_with_dhe(self):
        self.assertIsNone(self.server_extensions("\ttls psk key-exchange = dhe\n"))

    def test_psk_identity_with_record_version_3_3(self):
        """The PSK identity sniffer of accept_control_check_tls() took only record version 3.1; RFC 8446 5.1 allows 3.3.

        On a "tls = yes" listener of a realm with a certificate and PSKs, the sniffer picks the PSK context.
        """
        body = TLS_REALM % self.paths + PSK.replace("\ttls psk = yes\n", "\ttls psk = yes\n\ttls psk key-exchange = auto\n")
        d = self.start_daemon(body + PSK_POLICY, listen={"tls": "tls = yes"})
        hello = psk_ke_client_hello(b"psknas", bytes.fromhex(PSK_KEY))
        for v in (1, 3):
            with self.subTest(record_version="3.%d" % v), socket.create_connection((d.address, d.ports["tls"]), timeout=10.0) as s:
                s.sendall(hello[:2] + bytes([v]) + hello[3:])
                found = server_hello_extensions(s)
                self.assertIsNotNone(found, "no ServerHello")
                self.assertIn(41, found, "the server did not take the PSK")

    def test_psk_ke_with_auto(self):
        """The ClientHello itself is right: with "auto" the server takes the PSK without a key share."""
        found = self.server_extensions("\ttls psk key-exchange = auto\n")
        self.assertIsNotNone(found, "no ServerHello")
        self.assertIn(41, found, "the server did not take the PSK")
        self.assertNotIn(51, found, "a key share in a psk_ke session")

    def test_psk_dhe_ke_still_works(self):
        """openssl s_client offers psk_dhe_ke: the default must still let it in."""
        d = self.start_daemon(PSK + PSK_POLICY, listen=self.LISTEN)
        sock = tls.PskSocket((d.address, d.ports["psk"]), "psknas", PSK_KEY, timeout=10.0)
        self.assertTrue(self.connect(daemon=d, sock=sock, timeout=10.0).pap("alice", "alicepw").ok)


class ChildRealmTlsSettings(TlsTestCase):
    """A child realm with TLS contexts of its own takes the TLS settings of its parent into these contexts.

    complete_realm() built the contexts of the child before the child took
    the settings of its parent, so the contexts had the defaults.
    """

    BODY = None
    CLIENTS = {"certnas": "/CN=certnas.tactest"}
    PSK_LISTEN = {"psk": "tls = yes tls psk = yes realm = child"}
    # the devices of the child hide the address devices of the parent
    CHILD_PSK = PSK.replace("\ttls cipher-suites = TLS_AES_128_GCM_SHA256\n", "") + "\tdevice lo { address = 127.0.0.0/8 }\n"

    def start(self, parent, child, listen):
        return self.start_daemon(parent + "\trealm child {\n" + child + "\t}\n" + POLICY, listen=listen)

    def psk_login(self, d, *options):
        sock = tls.SClientSocket((d.address, d.ports["psk"]), ["-tls1_3", "-psk_identity", "psknas", "-psk", PSK_KEY]
                                 + list(options), timeout=10.0)
        return self.connect(daemon=d, sock=sock, timeout=10.0).pap("alice", "alicepw").ok

    def assertPskRefused(self, d, *options):
        with self.assertRaises((tacacs.Closed, ConnectionError)):
            self.psk_login(d, *options)

    def test_psk_dhe_supported_groups(self):
        d = self.start("\ttls psk dhe-supported-groups = P-384\n", self.CHILD_PSK, self.PSK_LISTEN)
        self.assertTrue(self.psk_login(d, "-groups", "P-384"))
        self.assertPskRefused(d, "-groups", "X25519")

    def test_psk_key_exchange(self):
        d = self.start("\ttls psk key-exchange = auto\n", self.CHILD_PSK, self.PSK_LISTEN)
        with socket.create_connection((d.address, d.ports["psk"]), timeout=10.0) as s:
            s.sendall(psk_ke_client_hello(b"psknas", bytes.fromhex(PSK_KEY)))
            found = server_hello_extensions(s)
        self.assertIsNotNone(found, "no ServerHello: the child refused psk_ke")
        self.assertIn(41, found, "the server did not take the PSK")

    def test_psk_hint(self):
        """The TLS 1.2 ServerKeyExchange carries the hint; s_client -debug prints it."""
        d = self.start("\ttls psk hint = parenthint\n", self.CHILD_PSK,
                       {"psk": "tls = yes tls psk = yes aaa.protocol = radius.tls realm = child"})
        p = subprocess.run(["openssl", "s_client", "-connect", "%s:%d" % (d.address, d.ports["psk"]), "-tls1_2",
                            "-psk_identity", "psknas", "-psk", PSK_KEY, "-debug"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        out = p.stdout.decode("utf-8", "replace")
        self.assertIn("Received PSK identity hint 'parenthint'", out, out[-2000:])

    def test_verify_depth(self):
        """Depth 0 allows no intermediate CA between the client certificate and the trusted root."""
        sub = self.ca.issue("depth-sub", "/O=tactest/CN=tactest depth sub", ca=True)
        crt, key = self.ca.issue("depth-leaf", "/CN=certnas.tactest", issuer=sub)
        chain = self.ca.path("depth-leaf-chain.crt")
        with open(chain, "w") as f:
            f.write(open(crt).read() + open(sub[0]).read())
        child = TLS_REALM % self.paths
        for depth, ok in (("", True), ("\ttls verify-depth = 0\n", False)):
            with self.subTest(depth=depth):
                d = self.start(depth, child, {"tls": "tls = yes realm = child"})
                connect = lambda: self.connect(daemon=d, listener="tls", tls=self.ca.context((chain, key)),
                                               server_hostname="localhost", timeout=10.0)
                if ok:
                    self.assertTrue(connect().pap("alice", "alicepw").ok)
                else:
                    self.assertRefused(connect)

    def test_sni_required(self):
        """The child context had no SNI callback, so the worker refused the connection that had the SNI of the child."""
        child = TLS_REALM % self.paths + "\t\ttls sni = localhost\n"
        d = self.start("\ttls sni required = yes\n", child, {"tls": "tls = yes realm = child"})
        self.assertTrue(self.connect_tls(daemon=d).pap("alice", "alicepw").ok)

    def test_parse_only_loads_the_ca_file_of_a_child(self):
        """A child without a certificate of its own took the contexts of its parent and did not load its tls ca-file."""
        code, out = parse_realm(self.ca, TLS_REALM % self.paths + '\trealm child {\n\t\ttls ca-file = "/nonexistent/child-ca.pem"\n\t}\n')
        self.assertEqual(code, 78, out[-500:])
        self.assertIn('realm child: tls ca-file "/nonexistent/child-ca.pem": SSL_CTX_load_verify_locations: ', out)

    def test_manual_names_the_ca_file_directive(self):
        """The directive of the manual heading parses; the heading said "tls cafile"."""
        with open(os.path.join(SOURCE, "tac_plus-ng", "doc", "manual.xml")) as f:
            heading = re.search(r"<literal>(tls [a-z-]+) =</literal>\s*<emphasis>\w+</emphasis>\s*</para>\s*"
                                r"<para>Specifies\s+a\s+file\s+with\s+the\s+CAs", f.read())
        self.assertIsNotNone(heading, "manual.xml: no heading before \"Specifies a file with the CAs\"")
        heading = heading.group(1)
        code, out = parse_realm(self.ca, TLS_REALM % self.paths + '\trealm child {\n\t\t%s = "/nonexistent/child-ca.pem"\n\t}\n' % heading)
        self.assertEqual(code, 78, out[-500:])
        self.assertIn('realm child: tls ca-file "/nonexistent/child-ca.pem": SSL_CTX_load_verify_locations: ', out)

    def test_ca_file_of_a_child(self):
        """The child checks a client certificate with its own tls ca-file and the parent with its own; both use the certificate of the parent."""
        other = tls.CA(type(self).__name__ + "-other-ca")
        self.addCleanup(other.remove)
        other_cert = other.issue("certnas", "/CN=certnas.tactest")
        d = self.start(TLS_REALM % self.paths, '\t\ttls ca-file = "%s"\n' % other.cert,
                       {"tls": "tls = yes", "child": "tls = yes realm = child"})

        def login(listener, cert):
            return self.connect(daemon=d, listener=listener, tls=self.ca.context(cert), server_hostname="localhost",
                                timeout=10.0).pap("alice", "alicepw")

        self.assertTrue(login("child", other_cert).ok)
        self.assertRefused(lambda: login("child", self.certs["certnas"]), login=lambda r: r)
        self.assertTrue(login("tls", self.certs["certnas"]).ok)
        self.assertRefused(lambda: login("tls", other_cert), login=lambda r: r)

    def test_ca_file_of_a_child_with_the_server_chain_of_the_parent(self):
        """The parent sends an intermediate CA that OpenSSL takes from its tls ca-file; the child sends it too."""
        sub = self.ca.issue("server-sub", "/O=tactest/CN=tactest server sub", ca=True)
        leaf = self.ca.issue("sub-server", "/O=tactest/CN=localhost", server=True, san="IP:127.0.0.1, IP:::1, DNS:localhost",
                             issuer=sub)
        bundle = self.ca.path("root-and-sub.crt")
        with open(bundle, "w") as out, open(self.ca.cert) as root, open(sub[0]) as f:
            out.write(root.read() + f.read())
        other = tls.CA(type(self).__name__ + "-chain-ca")
        self.addCleanup(other.remove)
        other_cert = other.issue("certnas", "/CN=certnas.tactest")
        child = '\t\ttls ca-file = "%s"\n\t\trealm grandchild {\n\t\t\ttls ca-file = "%s"\n\t\t}\n' % (other.cert, other.cert)
        d = self.start(tls_realm(cert=leaf[0], key=leaf[1], ca=bundle), child,
                       {"tls": "tls = yes", "child": "tls = yes realm = child", "grandchild": "tls = yes realm = grandchild"})
        for listener, cert in (("tls", self.certs["certnas"]), ("child", other_cert), ("grandchild", other_cert)):
            with self.subTest(listener=listener):
                c = self.connect(daemon=d, listener=listener, tls=self.ca.context(cert), server_hostname="localhost", timeout=10.0)
                self.assertTrue(c.pap("alice", "alicepw").ok)


class RecordSizeLimitCase(TlsTestCase):
    """record_size_limit (RFC 8449) through the custom extension of enable_server_record_size_limit().

    tactest/rslclient.c sends the extension, and max_fragment_length if
    asked; it reports the limit of the server, the negotiated
    max_fragment_length and the largest encrypted record it received.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            cc = shlex.split(os.environ.get("CC", "")) or ["cc"]
            if not shutil.which(cc[0]):
                raise unittest.SkipTest("no C compiler %s for tactest/rslclient.c" % cc[0])
            p = subprocess.run(cc + ["-E", "-x", "c", "-"], input=b"#include <openssl/ssl.h>\n",
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if p.returncode:
                raise unittest.SkipTest("no OpenSSL headers (openssl/ssl.h) for %s" % " ".join(cc))
            cls.client = cls.ca.path("rslclient")
            p = subprocess.run(cc + ["-o", cls.client, os.path.join(TACTEST, "rslclient.c"), "-lssl", "-lcrypto"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if p.returncode:
                raise AssertionError("%s does not compile tactest/rslclient.c:\n%s" % (" ".join(cc), p.stdout.decode()))
        except BaseException:
            super().tearDownClass()
            raise

    def handshake(self, version, limit, mfl=0):
        crt, key = self.certs["certnas"]
        port = self.daemon.ports["dtls" if version == "d12" else "tls"]
        out = subprocess.run([self.client, self.daemon.address, str(port), str(version), str(limit), str(mfl), crt, key],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20).stdout.decode()
        fields = dict(f.split("=", 1) for f in out.split("\n", 1)[0].split() if "=" in f)
        self.assertEqual(fields.get("handshake"), "ok", out)
        self.assertIn(fields.get("server_ext"), ("0", "1"), out)     # "bad": malformed or below 64
        return {k: int(v) for k, v in fields.items() if k != "handshake"}


class RecordSizeLimit(RecordSizeLimitCase):
    LISTEN = {"tls": "tls = yes"}
    BODY = TLS_REALM + "\ttls min version = TLSv1.2\n" + POLICY
    AEAD_TAG = 16       # TLS 1.3: the record holds the inner plaintext and the tag; rslclient offers AES-GCM only

    def test_no_limit_without_the_extension(self):
        self.assertEqual(self.handshake(13, 0)["server_ext"], 0)

    def test_tls12_limit(self):
        r = self.handshake(12, 1024)
        self.assertEqual(r["server_ext"], 1, r)
        self.assertEqual(r["mfl"], 0, r)

    def test_not_with_max_fragment_length(self):
        """A client that gets both extensions must abort (RFC 8449 section 5), and OpenSSL always answers max_fragment_length."""
        r = self.handshake(12, 1024, mfl=2)
        self.assertEqual(r["mfl"], 2, r)
        self.assertEqual(r["server_ext"], 0, r)

    def test_tls13_limit_holds_for_the_encrypted_handshake(self):
        """The limit holds from EncryptedExtensions on (RFC 8449 section 4); the Certificate record was larger than 600 bytes."""
        r = self.handshake(13, 600)
        self.assertEqual(r["server_ext"], 1, r)
        self.assertGreater(r["max_record"], self.AEAD_TAG, r)    # the client saw encrypted records
        self.assertLessEqual(r["max_record"] - self.AEAD_TAG, 600, r)

    def test_limit_that_openssl_cannot_keep_is_not_acknowledged(self):
        """SSL_set_max_send_fragment() takes no value below 512; in TLS 1.3 the limit includes the content type byte."""
        for version, limit in ((13, 256), (12, 256), (13, 512)):
            with self.subTest(version=version, limit=limit):
                self.assertEqual(self.handshake(version, limit)["server_ext"], 0)
        self.assertEqual(self.handshake(12, 512)["server_ext"], 1)

    def test_limit_of_the_server(self):
        """The server takes records of 2^14 bytes of content; in TLS 1.3 its limit counts the content type byte (RFC 8449 section 4)."""
        self.assertEqual(self.handshake(12, 1024)["server_limit"], 16384)
        self.assertEqual(self.handshake(13, 1024)["server_limit"], 16385)


class RecordSizeLimitDtls(RecordSizeLimitCase):
    """No record_size_limit on DTLS: a DTLS record is not split, so with a limit of 600 OpenSSL refuses to write
    an 800-byte RADIUS answer. Without the extension the client takes records of the usual size (RFC 8449 section 4).
    """

    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls"}
    BODY = TLS_REALM + DEVICES.replace("key = ipkey", "key = ipkey\n\t\tradius.key = radsecret") + RADSEC

    def test_no_limit_for_dtls(self):
        self.assertEqual(self.handshake("d12", 0)["server_ext"], 0)
        self.assertEqual(self.handshake("d12", 600)["server_ext"], 0)
