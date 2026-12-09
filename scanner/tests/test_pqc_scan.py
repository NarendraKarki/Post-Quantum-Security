"""Unit and local-server tests. Run with:  python3 -m unittest -v  (from the project root)."""

from __future__ import annotations

import os
import socket
import ssl
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pqc_scan import catalog, scoring, targets, tls_probe  # noqa: E402
from pqc_scan import ssh as sshmod


class CatalogTests(unittest.TestCase):
    def test_pq_groups_are_not_vulnerable(self):
        for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768"):
            f = catalog.classify_tls_group(g)
            self.assertFalse(f.quantum_vulnerable, g)
            self.assertFalse(f.hndl, g)

    def test_classical_groups_carry_hndl(self):
        for g in ("X25519", "secp256r1", "secp384r1", "ffdhe2048", "X448"):
            f = catalog.classify_tls_group(g)
            self.assertTrue(f.quantum_vulnerable, g)
            self.assertTrue(f.hndl, g)
            self.assertEqual(f.nist_deprecated, "after 2030")
            self.assertEqual(f.nist_disallowed, "after 2035")

    def test_tls12_suite_parsing(self):
        p = catalog.parse_tls12_suite("ECDHE-RSA-AES256-GCM-SHA384")
        self.assertEqual((p["kex"], p["auth"], p["symmetric"]), ("ECDHE", "RSA", "AES-256-GCM"))
        p = catalog.parse_tls12_suite("AES128-SHA")
        self.assertEqual((p["kex"], p["auth"], p["symmetric"]), ("RSA key transport", "RSA", "AES-128-CBC"))
        p = catalog.parse_tls12_suite("ECDHE-ECDSA-CHACHA20-POLY1305")
        self.assertEqual((p["kex"], p["auth"], p["symmetric"]), ("ECDHE", "ECDSA", "ChaCha20-Poly1305"))
        p = catalog.parse_tls12_suite("DHE-RSA-DES-CBC3-SHA")
        self.assertEqual((p["kex"], p["symmetric"]), ("DHE", "3DES"))

    def test_public_keys(self):
        self.assertEqual(catalog.classify_public_key("RSA", 1024).classical_status, "disallowed")
        self.assertEqual(catalog.classify_public_key("RSA", 2048).classical_status, "ok")
        self.assertTrue(catalog.classify_public_key("RSA", 4096).quantum_vulnerable)
        self.assertTrue(catalog.classify_public_key("Ed25519").quantum_vulnerable)
        self.assertFalse(catalog.classify_public_key("ML-DSA-65").quantum_vulnerable)

    def test_signature_algorithms(self):
        f = catalog.classify_signature_algorithm("sha1WithRSAEncryption")
        self.assertEqual(f.classical_status, "disallowed")
        f = catalog.classify_signature_algorithm("ecdsa-with-SHA256")
        self.assertEqual(f.algorithm, "ECDSA with SHA-256")
        self.assertTrue(f.quantum_vulnerable)
        self.assertEqual(catalog.classify_signature_algorithm("RSASSA-PSS").algorithm, "RSA-PSS")

    def test_symmetric(self):
        self.assertFalse(catalog.classify_symmetric("AES-256-GCM").quantum_vulnerable)
        self.assertEqual(catalog.classify_symmetric("3DES").classical_status, "disallowed")
        self.assertEqual(catalog.classify_symmetric("RC4").classical_status, "disallowed")

    def test_ssh(self):
        self.assertFalse(catalog.classify_ssh_kex("mlkem768x25519-sha256").hndl)
        self.assertFalse(catalog.classify_ssh_kex("sntrup761x25519-sha512@openssh.com").hndl)
        self.assertTrue(catalog.classify_ssh_kex("curve25519-sha256").hndl)
        self.assertEqual(catalog.classify_ssh_kex("diffie-hellman-group1-sha1").classical_status, "weak")
        self.assertEqual(catalog.classify_ssh_hostkey("ssh-rsa").classical_status, "disallowed")
        self.assertTrue(catalog.classify_ssh_hostkey("ssh-ed25519").quantum_vulnerable)
        self.assertTrue(catalog.classify_ssh_hostkey("rsa-sha2-512-cert-v01@openssh.com").quantum_vulnerable)

    def test_catalogue_export_has_rows(self):
        rows = catalog.export_catalogue_rows()
        self.assertGreater(len(rows), 30)
        self.assertIn("category", rows[0])


class ProbeTests(unittest.TestCase):
    def test_mlkem_fake_key_is_well_formed(self):
        ek = tls_probe.mlkem768_fake_encapsulation_key()
        self.assertEqual(len(ek), 1184)
        coeffs = tls_probe.unpack_12bit(ek[:1152])
        self.assertEqual(len(coeffs), 768)
        self.assertTrue(all(0 <= c < 3329 for c in coeffs))

    def test_client_hello_shape(self):
        ch = tls_probe.build_client_hello("example.com")
        self.assertEqual(ch[0], 0x16)
        rlen = struct.unpack("!H", ch[3:5])[0]
        self.assertEqual(len(ch), 5 + rlen)
        self.assertEqual(ch[5], 0x01)
        hlen = struct.unpack("!I", b"\x00" + ch[6:9])[0]
        self.assertEqual(rlen, 4 + hlen)
        self.assertIn(b"example.com", ch)
        self.assertIn(struct.pack("!H", 0x11EC), ch)

    def _server_hello(self, group=None, hrr=False, tls13=True):
        exts = b""
        if tls13:
            exts += struct.pack("!HH", 0x002B, 2) + struct.pack("!H", 0x0304)
        if group is not None:
            if hrr:
                exts += struct.pack("!HH", 0x0033, 2) + struct.pack("!H", group)
            else:
                share = b"\x00" * 32
                exts += struct.pack("!HH", 0x0033, 4 + len(share)) + struct.pack("!HH", group, len(share)) + share
        rnd = tls_probe.HRR_RANDOM if hrr else b"\x11" * 32
        body = (struct.pack("!H", 0x0303) + rnd + b"\x00" + struct.pack("!H", 0x1302) + b"\x00"
                + struct.pack("!H", len(exts)) + exts)
        return body

    def test_parse_server_hello_pq(self):
        r = tls_probe.parse_server_hello(self._server_hello(0x11EC))
        self.assertTrue(r.ok and r.tls13)
        self.assertEqual(r.selected_group_name, "X25519MLKEM768")
        self.assertTrue(r.pq_hybrid)
        self.assertFalse(r.hello_retry)

    def test_parse_hello_retry_classical(self):
        r = tls_probe.parse_server_hello(self._server_hello(0x0017, hrr=True))
        self.assertTrue(r.hello_retry)
        self.assertEqual(r.selected_group_name, "secp256r1")
        self.assertFalse(r.pq_hybrid)

    def test_parse_tls12_server_hello(self):
        r = tls_probe.parse_server_hello(self._server_hello(tls13=False))
        self.assertTrue(r.ok)
        self.assertFalse(r.tls13)
        self.assertFalse(r.pq_hybrid)

    def test_parse_server_key_exchange(self):
        self.assertEqual(tls_probe.parse_server_key_exchange(b"\x03\x00\x1d" + b"\x20" + b"\x00" * 32), "X25519")
        p = b"\x01" * 256
        self.assertEqual(tls_probe.parse_server_key_exchange(struct.pack("!H", 256) + p, 0x009F), "DHE 2048-bit prime")


KEXINIT_LISTS = [
    "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,curve25519-sha256,"
    "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
    "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
    "diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
    "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
    "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
    "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
]


def build_kexinit(lists=KEXINIT_LISTS) -> bytes:
    payload = bytes([sshmod.SSH_MSG_KEXINIT]) + b"\x00" * 16
    for item in lists:
        b = item.encode()
        payload += struct.pack("!I", len(b)) + b
    payload += b"\x00" + struct.pack("!I", 0)
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    packet = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack("!I", len(packet)) + packet


class FakeSshServer(threading.Thread):
    def __init__(self, banner=b"SSH-2.0-OpenSSH_9.9\r\n", lists=KEXINIT_LISTS):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.banner, self.lists = banner, lists
        self.start()

    def run(self):
        conn, _ = self.sock.accept()
        conn.sendall(self.banner)
        conn.recv(256)
        conn.sendall(build_kexinit(self.lists))
        conn.close()
        self.sock.close()


class SshTests(unittest.TestCase):
    def test_parse_kexinit(self):
        pkt = build_kexinit()
        plen = struct.unpack("!I", pkt[:4])[0]
        body = pkt[4:4 + plen]
        lists = sshmod.parse_kexinit(body[1:plen - body[0]])
        self.assertIn("mlkem768x25519-sha256", lists["kex"])
        self.assertEqual(lists["host_key"][0], "rsa-sha2-512")

    def test_scan_modern_openssh(self):
        srv = FakeSshServer()
        r = sshmod.scan_ssh("127.0.0.1", srv.port, timeout=3)
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.banner, "SSH-2.0-OpenSSH_9.9")
        self.assertTrue(r.pq_kex_first)
        self.assertIn("mlkem768x25519-sha256", r.pq_kex_offered)
        a = scoring.assess(r.findings, targets.Target("127.0.0.1", srv.port, "ssh"), True)
        self.assertEqual(a.hndl_exposure, "NO")
        self.assertEqual(a.signature_exposure, "YES")
        self.assertEqual(a.quantum_vulnerable, "Partly")
        self.assertEqual(a.hygiene_issues, [])

    def test_ssh_rsa_sha1_flagged_even_with_sha2(self):
        lists = list(KEXINIT_LISTS)
        lists[1] = "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
        srv = FakeSshServer(lists=lists)
        r = sshmod.scan_ssh("127.0.0.1", srv.port, timeout=3)
        a = scoring.assess(r.findings, targets.Target("127.0.0.1", srv.port, "ssh"), True)
        self.assertTrue(any(h.startswith("ssh-rsa:") for h in a.hygiene_issues), a.hygiene_issues)
        self.assertFalse(any(h.startswith("rsa-sha2") for h in a.hygiene_issues), a.hygiene_issues)

    def test_scan_legacy_ssh(self):
        legacy = list(KEXINIT_LISTS)
        legacy[0] = "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"
        legacy[1] = "ssh-rsa,ssh-dss"
        legacy[2] = legacy[3] = "aes128-cbc,3des-cbc,aes256-ctr"
        srv = FakeSshServer(banner=b"SSH-2.0-OpenSSH_7.4\r\n", lists=legacy)
        r = sshmod.scan_ssh("127.0.0.1", srv.port, timeout=3)
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.pq_kex_offered, [])
        a = scoring.assess(r.findings, targets.Target("127.0.0.1", srv.port, "ssh", data_lifetime_years=10,
                                                      internet_facing=True), True)
        self.assertEqual(a.hndl_exposure, "YES")
        self.assertEqual(a.quantum_vulnerable, "Yes")
        self.assertEqual(a.risk_score, 10)
        self.assertEqual(a.priority, "High")
        self.assertTrue(any("ssh-rsa" in h for h in a.hygiene_issues))


class ScanTargetSshTests(unittest.TestCase):
    def test_scan_target_legacy_ssh_end_to_end(self):
        from pqc_scan.scanner import scan_target
        legacy = list(KEXINIT_LISTS)
        legacy[0] = "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1"
        legacy[1] = "ssh-rsa"
        srv = FakeSshServer(banner=b"SSH-2.0-OpenSSH_7.4\r\n", lists=legacy)
        r = scan_target(targets.Target("127.0.0.1", srv.port, "ssh"), timeout=3)[0]
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.key_exchange, "curve25519-sha256, ecdh-sha2-nistp256, diffie-hellman-group14-sha1")
        self.assertEqual(r.assessment.hndl_exposure, "YES")


class TargetTests(unittest.TestCase):
    def test_specs(self):
        t = targets.parse_target_spec("example.com")
        self.assertEqual((t.host, t.port, t.protocol), ("example.com", 443, "tls"))
        t = targets.parse_target_spec("example.com:22")
        self.assertEqual((t.port, t.protocol), (22, "ssh"))
        t = targets.parse_target_spec("ssh://host.internal")
        self.assertEqual((t.port, t.protocol), (22, "ssh"))
        t = targets.parse_target_spec("tls://host:8443")
        self.assertEqual((t.port, t.protocol), (8443, "tls"))
        t = targets.parse_target_spec("[::1]:443")
        self.assertEqual((t.host, t.port), ("::1", 443))
        t = targets.parse_target_spec("cert:/tmp/x.pem")
        self.assertEqual((t.host, t.protocol), ("/tmp/x.pem", "cert"))


class ScoringTests(unittest.TestCase):
    def test_score_bands(self):
        kex = catalog.classify_tls_group("X25519")
        auth = catalog.classify_public_key("RSA", 2048)
        t = targets.Target("h", 443, "tls", data_lifetime_years=10, internet_facing=True, vendor_controlled=True)
        a = scoring.assess([kex, auth], t, True)
        self.assertEqual(a.risk_score, 11)
        self.assertEqual(a.priority, "High")
        t = targets.Target("h", 443, "tls", data_lifetime_years=2, internet_facing=False, vendor_controlled=False)
        a = scoring.assess([kex, auth], t, True)
        self.assertEqual(a.risk_score, 3)
        self.assertEqual(a.priority, "Low")

    def test_pq_kex_is_partly(self):
        kex = catalog.classify_tls_group("X25519MLKEM768")
        auth = catalog.classify_public_key("EC", curve="secp256r1")
        a = scoring.assess([kex, auth], targets.Target("h", 443, "tls"), True)
        self.assertEqual(a.quantum_vulnerable, "Partly")
        self.assertEqual(a.hndl_exposure, "NO")


@unittest.skipUnless(ssl.OPENSSL_VERSION_INFO >= (3, 5), "needs OpenSSL 3.5+ for ML-KEM")
class LocalTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from localserver import TlsServer, make_cert
        cls.rc, cls.rk = make_cert("rsa")
        cls.ec_c, cls.ec_k = make_cert("ec")
        cls.pq = TlsServer(cls.ec_c, cls.ec_k)
        cls.classical = TlsServer(cls.rc, cls.rk, configure=lambda c: c.set_ecdh_curve("prime256v1"))

        def cfg12(c):
            c.maximum_version = ssl.TLSVersion.TLSv1_2
        cls.tls12 = TlsServer(cls.rc, cls.rk, configure=cfg12)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.pq, cls.classical, cls.tls12):
            s.close()

    def test_pq_server(self):
        from pqc_scan.scanner import scan_target
        r = scan_target(targets.Target("127.0.0.1", self.pq.port, "tls", sni="localhost"), timeout=5)[0]
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.key_exchange, "X25519MLKEM768")
        self.assertEqual(r.assessment.hndl_exposure, "NO")
        self.assertEqual(r.certificate.key_type, "EC")

    def test_classical_server(self):
        from pqc_scan.scanner import scan_target
        r = scan_target(targets.Target("127.0.0.1", self.classical.port, "tls", sni="localhost"), timeout=5)[0]
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.key_exchange, "secp256r1")
        self.assertEqual(r.assessment.hndl_exposure, "YES")
        self.assertEqual(r.certificate.key_bits, 2048)

    def test_tls12_server(self):
        from pqc_scan.scanner import scan_target
        r = scan_target(targets.Target("127.0.0.1", self.tls12.port, "tls", sni="localhost"), timeout=5)[0]
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.protocol_detail, "TLSv1.2")
        self.assertIn(r.key_exchange, ("X25519", "secp256r1", "secp384r1"))
        self.assertEqual(r.assessment.hndl_exposure, "YES")


if __name__ == "__main__":
    unittest.main()


class ReportTests(unittest.TestCase):
    def test_docx_report_builds(self):
        try:
            import docx  # noqa: F401
        except ImportError:
            self.skipTest("python-docx not installed")
        import tempfile

        from pqc_scan.docx_report import build_docx
        from pqc_scan.scanner import Result
        kex = catalog.classify_tls_group("X25519")
        auth = catalog.classify_public_key("RSA", 2048)
        t = targets.Target("api.example.test", 443, "tls", asset_id="T-1", label="API", owner="Platform",
                           data_lifetime_years=10, internet_facing=True)
        r = Result(target=t, ok=True, protocol_detail="TLSv1.3", key_exchange="X25519", authentication="RSA-2048",
                   findings=[kex, auth], scanned_at="2026-12-08T00:00:00+00:00")
        r.assessment = scoring.assess([kex, auth], t, True)
        bad = Result(target=targets.Target("down.example.test", 443, "tls"), ok=False, error="timed out")
        bad.assessment = scoring.assess([], bad.target, False)
        out = os.path.join(tempfile.mkdtemp(), "r.docx")
        build_docx([r, bad], out, organisation="Test Org", author="Tester")
        self.assertGreater(os.path.getsize(out), 20000)
        d = docx.Document(out)
        text = "\n".join(p.text for p in d.paragraphs)
        self.assertIn("Executive summary", text)
        self.assertIn("Test Org", text)
        self.assertEqual(d.core_properties.author, "Tester")
