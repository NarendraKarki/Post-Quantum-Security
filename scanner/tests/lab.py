"""A local lab estate for testing and demonstrations.

Starts several TLS and SSH endpoints on 127.0.0.1, each configured in a
different cryptographic state, writes a targets CSV describing them as a
synthetic organisation, and keeps them running until you press Ctrl-C.

    python3 tests/lab.py              # start the lab, prints the targets file path
    python3 pqc_scan.py -f lab_targets.csv

Post-quantum TLS profiles need Python linked against OpenSSL 3.5 or later
(python.org or Homebrew Python on macOS; Apple's bundled Python is on
LibreSSL and will serve only the classical profiles). The script says which
profiles it could start.

Nothing here listens outside the loopback interface.
"""

from __future__ import annotations

import csv
import os
import socket
import ssl
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from localserver import TlsServer, make_cert  # noqa: E402

SSH_MSG_KEXINIT = 20


class SshProfileServer(threading.Thread):
    """Answers the SSH banner and KEXINIT exchange with a fixed algorithm list, then closes."""

    def __init__(self, banner: str, lists: list[str]):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.banner = banner.encode() + b"\r\n"
        self.packet = self._kexinit(lists)
        self.start()

    @staticmethod
    def _kexinit(lists):
        payload = bytes([SSH_MSG_KEXINIT]) + b"\x00" * 16
        for item in lists:
            b = item.encode()
            payload += struct.pack("!I", len(b)) + b
        payload += b"\x00" + struct.pack("!I", 0)
        pad = 8 - ((len(payload) + 5) % 8)
        if pad < 4:
            pad += 8
        packet = bytes([pad]) + payload + b"\x00" * pad
        return struct.pack("!I", len(packet)) + packet

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(3)
                conn.sendall(self.banner)
                conn.recv(256)
                conn.sendall(self.packet)
            except OSError:
                pass
            finally:
                conn.close()


MODERN_SSH = [
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,"
    "diffie-hellman-group16-sha512,ext-info-s,kex-strict-s-v00@openssh.com",
    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
    "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
    "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
    "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
]

LEGACY_SSH = [
    "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
    "ssh-rsa,ssh-dss",
    "aes128-cbc,3des-cbc,aes256-ctr",
    "aes128-cbc,3des-cbc,aes256-ctr",
    "hmac-sha1,hmac-md5,hmac-sha1-96",
    "hmac-sha1,hmac-md5,hmac-sha1-96",
    "none", "none", "", "",
]


def main() -> int:
    pq_capable = ssl.OPENSSL_VERSION_INFO >= (3, 5) and "LibreSSL" not in ssl.OPENSSL_VERSION
    rsa_c, rsa_k = make_cert("rsa")
    ec_c, ec_k = make_cert("ec")
    weak_c, weak_k = make_cert("rsa", bits=1024)

    servers = []
    rows = []

    def add(label, srv, protocol, asset_id, asset_class, function, owner, vendor, lifetime, internet, vendor_ctl, note):
        servers.append(srv)
        rows.append({
            "target": "127.0.0.1", "port": srv.port, "protocol": protocol, "asset_id": asset_id,
            "asset_class": asset_class, "label": label, "business_function": function,
            "location": "Lab (loopback)", "owner": owner, "vendor": vendor, "data_lifetime_years": lifetime,
            "internet_facing": internet, "vendor_controlled": vendor_ctl, "notes": note,
        })

    if pq_capable:
        add("Internet banking edge", TlsServer(ec_c, ec_k), "tls", "LAB-001", "Web, API and mobile channels",
            "Retail banking", "Head of Digital", "CDN provider", 10, "yes", "yes",
            "Edge already negotiates X25519MLKEM768")
    else:
        print("note: this Python cannot serve post-quantum TLS (needs OpenSSL 3.5+); PQ profile skipped")

    add("Payments API gateway", TlsServer(rsa_c, rsa_k, configure=lambda c: c.set_ecdh_curve("prime256v1")),
        "tls", "LAB-002", "Web, API and mobile channels", "Card payments", "Head of Platform", "",
        10, "yes", "no", "TLS 1.3 but classical P-256 only")

    def tls12(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
    add("Core banking integration layer", TlsServer(rsa_c, rsa_k, configure=tls12), "tls", "LAB-003",
        "Custom applications and libraries", "Account processing", "Head of Core Systems", "", 15, "no", "no",
        "TLS 1.2 only, ECDHE")

    def ancient(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            c.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, ssl.SSLError):
            pass
        c.set_ciphers("ALL:@SECLEVEL=0")
    add("ATM management console", TlsServer(weak_c, weak_k, configure=ancient), "tls", "LAB-004",
        "Payments, cards, ATMs and POS", "ATM fleet", "Head of Channels", "ATM vendor", 7, "no", "yes",
        "RSA-1024 certificate, TLS 1.0 enabled, static RSA accepted")

    def static_rsa(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("kRSA:@SECLEVEL=0")
    add("Partner file transfer portal", TlsServer(rsa_c, rsa_k, configure=static_rsa), "tls", "LAB-005",
        "Interbank, partner and third-party links", "Counterparty file exchange", "Head of Operations",
        "Transfer appliance vendor", 10, "yes", "yes", "Static RSA key transport only: no forward secrecy")

    add("Admin bastion (current OpenSSH)", SshProfileServer("SSH-2.0-OpenSSH_9.9", MODERN_SSH), "ssh", "LAB-006",
        "Interbank, partner and third-party links", "Privileged access", "Infrastructure", "", 5, "yes", "no",
        "PQ key exchange first")
    add("Legacy SFTP feed server", SshProfileServer("SSH-2.0-OpenSSH_7.4", LEGACY_SSH), "ssh", "LAB-007",
        "Interbank, partner and third-party links", "Statement feeds", "Head of Operations", "", 10, "yes", "no",
        "ssh-rsa, group1, CBC, MD5 MACs")

    out = os.path.abspath("lab_targets.csv")
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"lab estate running: {len(servers)} endpoints on 127.0.0.1 ({ssl.OPENSSL_VERSION})")
    for r in rows:
        print(f"  {r['asset_id']}  127.0.0.1:{r['port']:<6} {r['protocol']:<4} {r['label']}")
    print(f"targets file: {out}")
    print("scan with:    python3 pqc_scan.py -f lab_targets.csv")
    print("Ctrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    for s in servers:
        try:
            s.close()
        except AttributeError:
            s.sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
