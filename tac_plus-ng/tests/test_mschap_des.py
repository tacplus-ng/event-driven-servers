"""MS-CHAP when DES is not available (OpenSSL 3 without the legacy provider).

MS-CHAP computes the NT response with single DES. OpenSSL 3 has DES only in
the legacy provider, which main() loads. When that load fails, every DES call
fails. Before the fix, mschap_desencrypt() ignored the errors and
mschap_helper() compared the expected response buffer without a value in it.
Now the login fails and the daemon logs the DES error.
"""

import os
import unittest
from unittest import mock

from tactest import DaemonTestCase, features

CONFIG = """
	user alice {
		password ms-chap = clear alicepw
		password pap = clear alicepw
	}
	ruleset {
		rule { script { permit } }
	}
"""


@unittest.skipUnless({"openssl3", "crypto"} <= features(),
                     "MS-CHAP needs WITH_CRYPTO, and only OpenSSL 3 keeps DES in a separate provider")
class MsChapWithoutDes(DaemonTestCase):
    DEBUG_AUTHEN = 1 << 2      # report() writes the LOG_ERR line to stderr only with debug output

    def check(self, version):
        modules = os.path.dirname(self.scratch_file("no-legacy-module", ""))     # a directory without legacy.so
        # an OPENSSL_CONF of the host can load the legacy provider from an absolute path
        conf = self.scratch_file("openssl.cnf", "")
        with mock.patch.dict(os.environ, {"OPENSSL_MODULES": modules, "OPENSSL_CONF": conf}):
            d = self.start_daemon(CONFIG, debug=self.DEBUG_AUTHEN)
            r = self.connect(daemon=d).mschap("alice", "alicepw", version=version)
            self.assertEqual(r.status_name, "FAIL")
            self.wait_log("authentication", "login failed", daemon=d)
            with open(d.stderr_path) as f:
                self.assertIn("DES failed: no MS-CHAP response to compare", f.read())
            # only MS-CHAP fails: PAP needs no DES
            self.assertEqual(self.connect(daemon=d).pap("alice", "alicepw").status_name, "PASS")

    def test_mschap_v1_without_des(self):
        self.check(1)

    def test_mschap_v2_without_des(self):
        self.check(2)
