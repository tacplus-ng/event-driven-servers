"""tacng_crypt values: the tacng_crypt program and the decryption in the daemon."""

import os
import subprocess
import tempfile
import unittest

from tactest import DaemonTestCase, features
from tactest.daemon import parse_only, prefix, sanitizer_env

# "alicepw", encrypted with the tacng-key "demo" (version 1, the fastest key derivation)
ALICEPW_TACNG = r"$tacng$1$n5gfQxJPujFjMeBHKMGVm6IQfOOU88ecl7V4g2ObwfxOL0RBU5ETcuhFo9+yZxe+7P2S"

# shorter than a value with data; "$tacng$" has no version character
SHORT_VALUES = ("$tacng$", "$tacng$1", "$tacng$1$")

PARSE = "id = spawnd { listen = { port = 4949 } }\nid = tac_plus-ng {\n%s}\n"


def tacng_crypt(*args):
    """tacng_crypt with args: (exit code, stdout, stderr)."""
    path = os.path.join(prefix(), "bin", "tacng_crypt")
    p = subprocess.run([path] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       stdin=subprocess.DEVNULL, timeout=60, env=sanitizer_env())
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


@unittest.skipUnless("openssl" in features(), "tacng_crypt needs a build with OpenSSL")
class TacngCryptProgram(unittest.TestCase):

    def test_decrypt(self):
        self.assertEqual(tacng_crypt("-d", "demo", ALICEPW_TACNG), (0, "alicepw\n", ""))

    def test_encrypt_and_decrypt(self):
        code, out, err = tacng_crypt("-v", "1", "-e", "demo", "secret")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("$tacng$1$"), out)
        self.assertEqual(tacng_crypt("-d", "demo", out.strip()), (0, "secret\n", ""))

    def test_short_value_does_not_decrypt(self):
        for value in SHORT_VALUES:
            with self.subTest(value=value):
                self.assertEqual(tacng_crypt("-d", "demo", value), (1, "", "Operation failed\n"))


@unittest.skipUnless("openssl" in features(), "tacng-crypt needs a build with OpenSSL")
class TacngCryptConfiguration(DaemonTestCase):
    """The daemon decrypts a tacng value after it has read the whole configuration."""

    CONFIG = """
	tacng-key = demo
	user alice {
		password login = tacng '%s'
	}
	ruleset {
		rule { script { permit } }
	}
""" % ALICEPW_TACNG.replace("$", "$$")  # CONFIG is a string.Template

    def test_login(self):
        self.assertEqual(self.connect().ascii_login("alice", "alicepw").status_name, "PASS")

    def test_short_psk_value_is_a_configuration_error(self):
        for value in SHORT_VALUES:
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "tacng.cfg")
                with open(path, "w") as f:
                    f.write(PARSE % ("\ttacng-key = demo\n\tdevice nas {\n\t\taddress = 127.0.0.9\n"
                                     "\t\ttls psk id = nas\n\t\ttls psk key = tacng '%s'\n\t}\n" % value))
                code, out = parse_only(path)
                self.assertNotIn("Sanitizer", out)
                self.assertEqual(code, 78, out)
                self.assertIn("tacng-crypt value cannot be decrypted with the tacng-key", out)
