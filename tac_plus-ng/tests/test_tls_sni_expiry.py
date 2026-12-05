"""Certificate chain time checks across SNI realm changes."""

from typing import ClassVar

from test_tls import POLICY, TLS_REALM, TlsTestCase


class SniCertificateExpiry(TlsTestCase):
    """The selected realm controls certificate chain time checks on this connection."""

    BODY = None
    CLIENTS: ClassVar[dict] = {}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        intermediate = cls.ca.issue("intermediate", "/CN=test intermediate", ca=True, expired=True)
        cls.certs["certnas"] = cls.ca.issue("certnas", "/CN=certnas.tactest", issuer=intermediate)
        cls.paths["ca"] = intermediate[0]

    def test_child_realm_allows_expired_intermediate(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = no
            tls sni required = yes
            realm child {
                tls sni = localhost
                tls accept expired = yes
            }
        """ + POLICY
        daemon = self.start_daemon(body, listen={"tls": "tls = yes"})
        self.assertTrue(self.connect_tls(daemon=daemon).pap("alice", "alicepw").ok)


class StrictSniCertificateExpiry(TlsTestCase):
    """A current client certificate lets both verification stages finish."""

    BODY = None

    def test_child_realm_enables_chain_time_checks(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = yes
            tls sni required = yes
            realm child {
                tls sni = localhost
                tls accept expired = no
            }
        """ + POLICY
        debug_net = 1 << 14
        daemon = self.start_daemon(body, listen={"tls": "tls = yes"}, debug=debug_net)
        self.assertTrue(self.connect_tls(daemon=daemon).pap("alice", "alicepw").ok)
        with open(daemon.stderr_path) as log:
            self.assertIn("certificate chain time checks enabled", log.read())


class ListenerRealmCertificateExpiry(TlsTestCase):
    """Without SNI, the realm of the listener controls the time checks, also when it shares the SSL_CTX of its parent.

    The child inherits the SSL_CTX of its parent, which has the time check
    flags of the parent. A child with its own SSL_CTX got it before it
    inherited "tls accept expired" from its parent.
    """

    BODY = None
    CLIENTS: ClassVar[dict] = {}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        intermediate = cls.ca.issue("intermediate", "/CN=test intermediate", ca=True, expired=True)
        cls.certs["certnas"] = cls.ca.issue("certnas", "/CN=certnas.tactest", issuer=intermediate)
        cls.paths["ca"] = intermediate[0]

    def connect_without_sni(self, daemon):
        tls = self.context("certnas")
        tls.check_hostname = False      # no server_hostname, so no SNI
        return self.connect(daemon=daemon, listener="tls", tls=tls, server_hostname=None, timeout=10.0)

    def test_child_with_the_context_of_its_parent_checks_the_time(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = yes
            realm child {
                tls accept expired = no
            }
        """ + POLICY
        daemon = self.start_daemon(body, listen={"tls": "tls = yes realm = child"})
        self.assertRefused(lambda: self.connect_without_sni(daemon))

    def test_child_with_its_own_context_inherits_accept_expired(self):
        body = """
            tls accept expired = yes
            realm child {
        """ + TLS_REALM % self.paths + """
            }
        """ + POLICY
        daemon = self.start_daemon(body, listen={"tls": "tls = yes realm = child"})
        self.assertTrue(self.connect_without_sni(daemon).pap("alice", "alicepw").ok)

    def test_parent_listener_keeps_its_setting(self):
        body = TLS_REALM % self.paths + """
            tls accept expired = yes
            realm child {
                tls accept expired = no
            }
        """ + POLICY
        daemon = self.start_daemon(body, listen={"tls": "tls = yes"})
        self.assertTrue(self.connect_without_sni(daemon).pap("alice", "alicepw").ok)
