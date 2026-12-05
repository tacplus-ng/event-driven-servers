"""tactester: the RADIUS client prints the attributes of the reply, and nothing else.

rad_attr_val_dump1() did not compare the length of an attribute with the
bytes left in the reply. An attribute that claims more bytes than the
packet has made it dump bytes after the packet, and the unsigned rest
length wrapped, so the walk went on through the uninitialized reply
buffer.
"""

import base64
import hashlib
import hmac
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from tactest import SOURCE, DaemonTestCase, radius, tactester
from tactest.daemon import sanitizer_env

DICTIONARY = os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg")
SECRET = "radsecret"
NAS = "127.0.0.6"
ACCESS_ACCEPT = 2
ACCOUNTING_RESPONSE = 5

POLICY = """
	include = "@DICTIONARY@"
	device radius-nas {
		address = @NAS@
		key = tactest
		radius.key = @SECRET@
	}
	user alice {
		password login = clear alicepw
		password pap = login
	}
	profile admin {
		script {
			if (aaa.protocol == radius) {
				set radius[Reply-Message] = "first"
				set radius[Reply-Message] = "second"
				set radius[Login-TCP-Port] = 2323
				permit
			}
		}
	}
	ruleset {
		rule { script { profile = admin permit } }
	}
""".replace("@DICTIONARY@", DICTIONARY).replace("@NAS@", NAS).replace("@SECRET@", SECRET)

CLIENT = """
id = tactester {
	include = "@DICTIONARY@"
	server radius.udp {
		protocol = radius.udp
		destination address = @ADDRESS@
		destination port = @PORT@
		source address = @NAS@
		key = @SECRET@
		timeout = 5
		retry = 0
	}
}
"""


def run_tactester(test, tmp, address, port, *args, client=CLIENT, server="radius.udp", returncode=0):
    """tactester as client of address:port, by default RADIUS/UDP: its output lines."""
    cfg = os.path.join(tmp, "tactester.cfg")
    text = client
    for key, value in (("@DICTIONARY@", DICTIONARY), ("@ADDRESS@", address), ("@PORT@", str(port)),
                       ("@NAS@", NAS), ("@SECRET@", SECRET)):
        text = text.replace(key, value)
    with open(cfg, "w") as f:
        f.write(text)
    p = subprocess.run([tactester.binary(), "-C", cfg, "-s", server, *args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30, env=sanitizer_env(),
                       check=False)
    out = p.stdout.decode("utf-8", "replace")
    test.assertEqual(p.returncode, returncode, out)
    # the Message-Authenticator differs for each reply
    return [re.sub(r"^Message-Authenticator=.*", "Message-Authenticator=...", line) for line in out.splitlines()]


class TactesterOfTheBuild(unittest.TestCase):
    """The tests use tactester only when the tac_plus-ng of the same installation has OpenSSL."""

    def binary(self, version):
        """tactester.binary() for an installation whose tac_plus-ng -v prints version."""
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "sbin"))
            for name, text in (("tac_plus-ng", "#!/bin/sh\necho '%s' >&2\n" % version), ("tactester", "#!/bin/sh\n")):
                path = os.path.join(tmp, "sbin", name)
                with open(path, "w") as f:
                    f.write(text)
                os.chmod(path, 0o755)
            with mock.patch.dict(os.environ, {"TACTEST_PREFIX": tmp}):
                return tactester.binary() and os.path.basename(tactester.binary())

    def test_tactester_of_an_earlier_build_with_openssl(self):
        self.assertIsNone(self.binary("tac_plus-ng version 1/PCRE2"))

    def test_tactester_of_a_build_with_openssl(self):
        self.assertEqual(self.binary("tac_plus-ng version 1/PCRE2/OpenSSL 3"), "tactester")


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class RadiusUdp(DaemonTestCase):
    CONFIG = POLICY
    UDP = True

    def client(self, *args):
        return run_tactester(self, self.daemon.tmp, self.daemon.address, self.daemon.udp_port, *args)

    def test_access_accept_lists_the_reply_attributes(self):
        self.assertEqual(self.client("-m", "authc", "-u", "alice", "-p", "alicepw"),
                         ["authc ack", "Reply-Message=first", "Reply-Message=second", "Login-TCP-Port=2323",
                          "Message-Authenticator=..."])

    def test_accounting_response_lists_no_attributes(self):
        self.assertEqual(self.client("-m", "acct", "-u", "alice", "Acct-Status-Type=Start"),
                         ["acct ack", "Message-Authenticator=..."])


VENDOR_DICTIONARIES = """
	radius.dictionary Short 64998 format = 2, 1 {
		attribute Short-Group		301	string
		attribute Short-Reply		302	string
	}
	radius.dictionary Wide 64999 format = 4, 0 {
		attribute Wide-Role		70000	string
		attribute Wide-Reply		70001	string
	}
	radius.dictionary Long 64997 format = 1, 2 {
		attribute Long-Group		1	string
		attribute Long-Count		2	integer
		attribute Long-Address		3	ipv6addr
		attribute Long-Reply		4	string
	}
"""


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class RadiusVendorFormat(DaemonTestCase):
    """tactester writes the length field of a sub-attribute with the length width of the dictionary format."""

    UDP = True
    CONFIG = POLICY.split("\tprofile admin")[0] + VENDOR_DICTIONARIES + """
	log radargs {
		destination = "$tmp/radargs.log"
		radius.access format = "ARGS $${args}"
		radius.accounting format = "ARGS $${args}"
	}
	radius.access log = radargs
	radius.accounting log = radargs
	profile vendor {
		script {
			set radius[Short:Short-Reply] = "s"
			set radius[Wide:Wide-Reply] = "w"
			set radius[Long:Long-Reply] = "l"
			permit
		}
	}
	ruleset {
		rule { script { profile = vendor permit } }
	}
"""

    def client(self, mode, *attributes):
        args = ["-m", mode, "-u", "alice"] + (["-p", "alicepw"] if mode == "authc" else ["Acct-Status-Type=Start"])
        client = CLIENT.replace("\tserver ", VENDOR_DICTIONARIES + "\tserver ", 1)
        return run_tactester(self, self.daemon.tmp, self.daemon.address, self.daemon.udp_port, *args, *attributes,
                             client=client)

    def assert_sent(self, attribute, logged=None):
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                offset = self.daemon.log_size("radargs")
                lines = self.client(mode, attribute)
                self.assertEqual(lines[0], mode + " ack", lines)
                if mode == "authc":
                    # the reply decoder reads the same formats
                    self.assertEqual(lines[1:4], ["Short:Short-Reply=s", "Wide:Wide-Reply=w", "Long:Long-Reply=l"])
                self.daemon.wait_log("radargs", " " + (logged or attribute) + " ", offset=offset)

    def test_format_2_1(self):
        self.assert_sent("Short:Short-Group=ops")

    def test_format_4_0(self):
        self.assert_sent("Wide:Wide-Role=ops")

    def test_format_1_2(self):
        self.assert_sent("Long:Long-Group=ops")

    def test_format_1_2_integer_and_ipv6_address(self):
        self.assert_sent("Long:Long-Count=7")
        self.assert_sent("Long:Long-Address=2001:db8::1")

    def test_format_4_0_longest_value(self):
        """Vendor-Specific header 6, type 4, no length field: a value of 245 bytes fills the 255 bytes."""
        self.assert_sent("Wide:Wide-Role=" + "x" * 245)


PSK_KEY = "0123456789abcdef0123456789abcdef"

DTLS_PSK_CLIENT = """
id = tactester {
	include = "@DICTIONARY@"
	server radius.dtls {
		protocol = radius.dtls
		destination address = @ADDRESS@
		destination port = @PORT@
		tls psk id = psknas
		tls psk key = hex @PSK_KEY@
		timeout = 5
		retry = 0
	}
}
""".replace("@PSK_KEY@", PSK_KEY)


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class RadiusDtlsPskDefaultCiphers(DaemonTestCase):
    """DTLS 1.2 PSK without "tls ciphers" on either side: the default TLS 1.2 lists share a PSK cipher."""

    LISTEN = {"dtls": "protocol = UDP tls = yes tls psk = yes"}
    CONFIG = """
	tls psk = yes
	device psknas {
		tls psk id = psknas
		tls psk key = hex %s
	}
""" % PSK_KEY + POLICY

    ACCEPT = ["authc ack", "Reply-Message=first", "Reply-Message=second", "Login-TCP-Port=2323",
              "Message-Authenticator=..."]

    def login(self, client):
        return run_tactester(self, self.daemon.tmp, self.daemon.address, self.daemon.ports["dtls"], "-m", "authc",
                             "-u", "alice", "-p", "alicepw", client=client, server="radius.dtls")

    def test_access_accept(self):
        self.assertEqual(self.login(DTLS_PSK_CLIENT), self.ACCEPT)

    def test_base64_key(self):
        """The same key as base64: tactester uses the decoded bytes, not the base64 text."""
        key = base64.b64encode(bytes.fromhex(PSK_KEY)).decode()
        client = DTLS_PSK_CLIENT.replace("hex " + PSK_KEY, "base64 '%s'" % key)
        self.assertEqual(self.login(client), self.ACCEPT)

    def test_hex_key_of_another_server(self):
        """The hex key of a server that -s does not select does not replace the key of the selected server."""
        client = DTLS_PSK_CLIENT.replace("\n}\n", """
	server other {
		protocol = radius.dtls
		destination address = @ADDRESS@
		destination port = @PORT@
		tls psk id = other
		tls psk key = hex ffffffffffffffffffffffffffffffff
	}
}
""")
        self.assertEqual(self.login(client), self.ACCEPT)


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class MalformedReply(unittest.TestCase):
    """A server that answers with an attribute longer than the rest of the Access-Accept."""

    ADDRESS = "127.0.0.1"

    def serve(self, attributes, trailer):
        """Answer one Access-Request with an Access-Accept: attributes, Message-Authenticator, trailer.

        tactester looks for the Message-Authenticator before it dumps the
        reply, so a malformed attribute must come after it.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind((self.ADDRESS, 0))
        port = sock.getsockname()[1]
        sock.settimeout(30)

        def answer():
            req, peer = sock.recvfrom(4096)
            identifier, request_authenticator = req[1], req[4:20]
            ma = len(attributes) + 2
            attrs = attributes + bytes([radius.MESSAGE_AUTHENTICATOR, 18]) + bytes(16) + trailer
            head = struct.pack("!BBH", ACCESS_ACCEPT, identifier, radius.HEADER_LEN + len(attrs))
            mac = hmac.new(SECRET.encode(), head + request_authenticator + attrs, hashlib.md5).digest()
            attrs = attrs[:ma] + mac + attrs[ma + 16:]
            # RFC 2865 3: MD5(Code + Identifier + Length + Request Authenticator + Attributes + secret)
            auth = hashlib.md5(head + request_authenticator + attrs + SECRET.encode()).digest()
            sock.sendto(head + auth + attrs, peer)

        t = threading.Thread(target=answer, daemon=True)
        t.start()
        self.addCleanup(t.join, 30)
        return port

    def test_malformed_attribute_ends_the_dump(self):
        for name, trailer in (("longer than the rest of the packet", bytes([radius.REPLY_MESSAGE, 40]) + b"abc"),
                              ("length below 2", bytes([radius.REPLY_MESSAGE, 1]) + b"abc")):
            with self.subTest(name):
                port = self.serve(bytes([radius.REPLY_MESSAGE, 4]) + b"ok", trailer)
                with tempfile.TemporaryDirectory() as tmp:
                    lines = run_tactester(self, tmp, self.ADDRESS, port, "-m", "authc", "-u", "alice", "-p", "alicepw")
                self.assertEqual(lines, ["authc ack", "Reply-Message=ok", "Message-Authenticator=..."])

    def test_two_byte_attribute_at_the_end(self):
        """An attribute of only type and length is valid at the end of the packet too."""
        port = self.serve(b"", bytes([radius.REPLY_MESSAGE, 2]))
        with tempfile.TemporaryDirectory() as tmp:
            lines = run_tactester(self, tmp, self.ADDRESS, port, "-m", "authc", "-u", "alice", "-p", "alicepw")
        self.assertEqual(lines, ["authc ack", "Message-Authenticator=...", "Reply-Message="])


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class TlsSetupFailure(unittest.TestCase):
    """tactester stops when it cannot set up TLS, and sends nothing in plain text."""

    ADDRESS = "127.0.0.1"
    CLIENT = """
id = tactester {
	server tacacs.tls {
		protocol = tacacs.tls
		destination address = @ADDRESS@
		destination port = @PORT@
		tls ciphers = NO-SUCH-CIPHER
		timeout = 5
		retry = 0
	}
}
"""

    def test_invalid_tls_ciphers(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        sock.bind((self.ADDRESS, 0))
        sock.listen(1)
        sock.settimeout(30)
        received = []

        def serve():
            conn, _ = sock.accept()
            with conn:
                conn.settimeout(30)
                received.append(conn.recv(4096))

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "tactester.cfg")
            with open(cfg, "w") as f:
                f.write(self.CLIENT.replace("@ADDRESS@", self.ADDRESS).replace("@PORT@", str(sock.getsockname()[1])))
            p = subprocess.run([tactester.binary(), "-C", cfg, "-s", "tacacs.tls", "-m", "authc", "-u", "alice",
                                "-p", "alicepw"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=30, env=sanitizer_env(), check=False)
        t.join(30)
        out = p.stdout.decode("utf-8", "replace")
        self.assertEqual(received, [b""], out)
        # exit(-1) after the message: a crash or a sanitizer report must not pass as the refusal
        self.assertEqual(p.returncode, 255, out)
        self.assertIn("Connection setup failed", out)
        self.assertNotRegex(out, r"Sanitizer|runtime error:")


@unittest.skipUnless(tactester.binary(), "no tactester; run-tests builds it only with OpenSSL")
class RequestSize(unittest.TestCase):
    """tactester sends a request of up to 4096 bytes (RFC 2865 3) and refuses a larger one before it writes it."""

    ADDRESS = "127.0.0.1"

    def send(self, mode, attributes, requests=None, client=CLIENT, returncode=0):
        """tactester against a server that answers one request: its output lines and the size of the request.

        requests, a list, gets the request.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind((self.ADDRESS, 0))
        sock.settimeout(5)
        sizes = []

        def answer():
            try:
                req, peer = sock.recvfrom(65536)
            except socket.timeout:
                return
            sizes.append(len(req))
            if requests is not None:
                requests.append(req)
            attrs = bytes([radius.MESSAGE_AUTHENTICATOR, 18]) + bytes(16)
            code = ACCESS_ACCEPT if mode == "authc" else ACCOUNTING_RESPONSE
            head = struct.pack("!BBH", code, req[1], radius.HEADER_LEN + len(attrs))
            mac = hmac.new(SECRET.encode(), head + req[4:20] + attrs, hashlib.md5).digest()
            attrs = attrs[:2] + mac
            auth = hashlib.md5(head + req[4:20] + attrs + SECRET.encode()).digest()
            sock.sendto(head + auth + attrs, peer)

        t = threading.Thread(target=answer, daemon=True)
        t.start()
        args = ["-m", mode, "-u", "alice"] + (["-p", "alicepw"] if mode == "authc" else []) + attributes
        with tempfile.TemporaryDirectory() as tmp:
            lines = run_tactester(self, tmp, self.ADDRESS, sock.getsockname()[1], *args, client=client,
                                  returncode=returncode)
        t.join(10)
        sock.setblocking(False)
        try:    # a request that came after answer() stopped waiting
            sizes.append(len(sock.recv(65536)))
        except BlockingIOError:
            pass
        return lines, sizes

    def fill(self, mode, size):
        """Class attributes that make the request of mode size bytes long."""
        _, sizes = self.send(mode, ["Class=x"])
        self.assertEqual(len(sizes), 1)
        room = size - sizes[0] + 3          # "Class=x" is 3 bytes
        attributes = []
        while room:
            n = min(room, 255)
            if room - n in (1, 2):          # an attribute has at least 3 bytes
                n = room - 3
            attributes.append("Class=" + "x" * (n - 2))
            room -= n
        return attributes

    def test_request_of_4096_bytes(self):
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, self.fill(mode, 4096))
                self.assertEqual(sizes, [4096], lines)
                self.assertEqual(lines[0], mode + " ack", lines)

    def test_request_of_4097_bytes(self):
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, self.fill(mode, 4097))
                self.assertEqual((lines, sizes), ([mode + " nak"], []))

    def test_attributes_one_byte_past_the_buffer(self):
        """The attributes end one byte after the 4096 bytes of the packet buffer (the check of each attribute)."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, self.fill(mode, 4096 + 18 + 1))
                self.assertEqual((lines, sizes), ([mode + " nak"], []))

    def test_vendor_specific_attribute(self):
        """The length of a Vendor-Specific attribute counts its type, length and vendor id (RFC 2865 5.26)."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                requests = []
                lines, _ = self.send(mode, ["Cisco:Cisco-AVPair=ab"], requests)
                self.assertEqual(lines[0], mode + " ack", lines)
                attrs, vsa = requests[0][radius.HEADER_LEN:], None
                while len(attrs) >= 2 and attrs[1] >= 2:
                    if attrs[0] == 26:
                        vsa = attrs[:attrs[1]]
                    attrs = attrs[attrs[1]:]
                # type 26, length 10, vendor 9, then Cisco-AVPair (1), length 4, "ab"
                self.assertEqual(vsa, bytes([26, 10]) + struct.pack("!I", 9) + bytes([1, 4]) + b"ab")

    def test_vendor_specific_attribute_over_255_bytes(self):
        """Format 1, 2: header 6, type 1, length 2 and a value of 247 bytes do not fit the length byte of attribute 26."""
        client = CLIENT.replace("\tserver ", VENDOR_DICTIONARIES + "\tserver ", 1)
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, ["Long:Long-Group=" + "x" * 247], client=client)
                self.assertEqual((lines, sizes), ([mode + " nak"], []))

    def test_ipv6_address_without_a_vendor(self):
        """The first colon of the value was taken for the separator of the vendor: "missing value"."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                requests = []
                lines, _ = self.send(mode, ["NAS-IPv6-Address=2001:db8::1"], requests)
                self.assertEqual(lines[0], mode + " ack", lines)
                attr = bytes([95, 18]) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
                self.assertIn(attr, requests[0][radius.HEADER_LEN:])

    def test_vendor_name_with_an_equals_sign(self):
        """The name before the first "=" was taken for the attribute name, so "Acme=Lab:Role" was unknown."""
        client = CLIENT.replace("\tserver ", '\tradius.dictionary "Acme=Lab" 64996 {\n\t\tattribute Role 1 string\n\t}\n\tserver ', 1)
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                requests = []
                lines, _ = self.send(mode, ["Acme=Lab:Role=ops"], requests, client=client)
                self.assertEqual(lines[0], mode + " ack", lines)
                self.assertIn(bytes([26, 11]) + struct.pack("!I", 64996) + bytes([1, 5]) + b"ops",
                              requests[0][radius.HEADER_LEN:])

    def test_more_attributes_than_tactester_takes(self):
        """aaa_set() refused the 65th attribute, and tactester sent the request without it."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, ["NAS-Port=1"] * 65, returncode=255)
                self.assertEqual(sizes, [], lines)
                self.assertIn("more than 64 attributes", lines)

    def test_attribute_type_without_an_encoder(self):
        """An octets attribute: tactester wrote a Vendor-Specific attribute with no sub-attribute and sent it."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, ["Microsoft:MS-CHAP-Challenge=0123"], returncode=255)
                self.assertEqual(sizes, [], lines)
                self.assertIn("RADIUS attribute 'Microsoft:MS-CHAP-Challenge': type not supported", lines)

    def test_attribute_type_without_an_encoder_in_a_full_request(self):
        """The size check came first: with 11 bytes left, the request gave "nak", not the message."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                attributes = self.fill(mode, 4096 + 18 - 11) + ["Microsoft:MS-CHAP-Challenge=0123"]
                lines, sizes = self.send(mode, attributes, returncode=255)
                self.assertEqual(sizes, [], lines)
                self.assertIn("RADIUS attribute 'Microsoft:MS-CHAP-Challenge': type not supported", lines)

    def test_error_message_without_the_value(self):
        """A value can be a secret: the messages of a refused attribute printed the whole argument."""
        for attributes, text in ((["No-Such-Attribute=SECRET"], "RADIUS attribute 'No-Such-Attribute' unknown"),
                                 (["Microsoft:MS-CHAP-Challenge=SECRET"], "RADIUS attribute 'Microsoft:MS-CHAP-Challenge': type not supported"),
                                 (["Reply-Message=SECRET"] * 65, "more than 64 attributes")):
            with self.subTest(text=text):
                lines, sizes = self.send("authc", attributes, returncode=255)
                self.assertEqual(sizes, [], lines)
                self.assertIn(text, lines)
                self.assertFalse([l for l in lines if "SECRET" in l], lines)

    def test_attributes_past_the_buffer(self):
        """The attributes alone are longer than the 4096 bytes of the packet buffer."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, ["Class=" + "x" * 253] * 20)
                self.assertEqual((lines, sizes), ([mode + " nak"], []))

    def test_value_longer_than_an_attribute(self):
        """253 bytes is the longest value: the length field of an attribute has one byte."""
        for mode in ("authc", "acct"):
            with self.subTest(mode=mode):
                lines, sizes = self.send(mode, ["Class=" + "x" * 254])
                self.assertEqual((lines, sizes), ([mode + " nak"], []))


if __name__ == "__main__":
    unittest.main()
