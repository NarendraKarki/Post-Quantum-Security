"""SSH server scan.

Reads the server's identification banner and its KEXINIT message, which
lists every key-exchange, host-key, cipher and MAC algorithm the server
offers. No authentication is attempted and no key exchange is completed;
the connection is closed after KEXINIT.

Post-quantum key exchange in SSH:
- mlkem768x25519-sha256: OpenSSH 9.9 and later (default from 10.0).
- sntrup761x25519-sha512@openssh.com: OpenSSH 8.5 and later (default from 9.0).
Host-key (signature) algorithms are still classical in mainstream
implementations as of December 2026.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from . import catalog
from .catalog import Finding

SSH_MSG_KEXINIT = 20


@dataclass
class SshScan:
    host: str
    port: int
    ok: bool = False
    error: str = ""
    banner: str = ""
    kex_algorithms: list[str] = field(default_factory=list)
    host_key_algorithms: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    pq_kex_offered: list[str] = field(default_factory=list)
    pq_kex_first: bool = False
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_line(sock: socket.socket, limit: int = 4096) -> bytes:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limit:
        ch = sock.recv(1)
        if not ch:
            break
        buf += ch
    return buf


def parse_kexinit(payload: bytes) -> dict:
    """Parse an SSH_MSG_KEXINIT payload (RFC 4253 section 7.1)."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ValueError("not a KEXINIT message")
    pos = 1 + 16  # message id + cookie
    names = []
    for _ in range(10):
        (ln,) = struct.unpack("!I", payload[pos:pos + 4])
        pos += 4
        raw = payload[pos:pos + ln]
        pos += ln
        names.append([n for n in raw.decode("ascii", "replace").split(",") if n])
    return {
        "kex": names[0], "host_key": names[1],
        "enc_c2s": names[2], "enc_s2c": names[3],
        "mac_c2s": names[4], "mac_s2c": names[5],
        "comp_c2s": names[6], "comp_s2c": names[7],
    }


def scan_ssh(host: str, port: int = 22, timeout: float = 6.0) -> SshScan:
    r = SshScan(host=host, port=port)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Servers may send pre-banner lines; the identification string starts with SSH-.
            for _ in range(20):
                line = _read_line(sock)
                if not line:
                    raise ConnectionError("no SSH banner received")
                if line.startswith(b"SSH-"):
                    r.banner = line.strip().decode("ascii", "replace")
                    break
            else:
                raise ConnectionError("no SSH identification string")
            sock.sendall(b"SSH-2.0-pqc_scan_0.1\r\n")
            # Binary packet: uint32 packet_length, byte padding_length, payload, padding
            (plen,) = struct.unpack("!I", _read_exact(sock, 4))
            if plen > 1_000_000:
                raise ConnectionError("implausible packet length")
            body = _read_exact(sock, plen)
            pad = body[0]
            payload = body[1:plen - pad]
            lists = parse_kexinit(payload)
        r.kex_algorithms = lists["kex"]
        r.host_key_algorithms = lists["host_key"]
        r.ciphers = sorted(set(lists["enc_c2s"]) | set(lists["enc_s2c"]))
        r.macs = sorted(set(lists["mac_c2s"]) | set(lists["mac_s2c"]))
        r.ok = True
    except (OSError, ConnectionError, ValueError, struct.error) as exc:
        r.error = str(exc) or exc.__class__.__name__
        return r

    r.pq_kex_offered = [k for k in r.kex_algorithms
                        if k.lower().startswith(catalog.SSH_PQ_KEX_PREFIXES)]
    real_kex = [k for k in r.kex_algorithms if not k.startswith(("ext-info", "kex-strict"))]
    r.pq_kex_first = bool(real_kex) and real_kex[0] in r.pq_kex_offered
    r.findings = _assess(r)
    return r


def _assess(r: SshScan) -> list[Finding]:
    f: list[Finding] = []
    real_kex = [k for k in r.kex_algorithms if not k.startswith(("ext-info", "kex-strict"))]
    if r.pq_kex_offered:
        fx = catalog.classify_ssh_kex(r.pq_kex_offered[0])
        fx.algorithm = ", ".join(r.pq_kex_offered)
        if not r.pq_kex_first:
            fx.note += (" Offered but not first in the server's list; the client's preference "
                        "decides in SSH, so make sure clients prefer it too.")
        classical = [k for k in real_kex if k not in r.pq_kex_offered]
        if classical:
            fx.note += (f" Classical fallbacks still enabled ({len(classical)}): a client that does not "
                        "offer PQ gets a quantum-vulnerable exchange.")
        f.append(fx)
    else:
        if real_kex:
            fx = catalog.classify_ssh_kex(real_kex[0])
            fx.algorithm = ", ".join(real_kex[:4]) + (" ..." if len(real_kex) > 4 else "")
            fx.note = "No post-quantum key exchange offered. " + fx.note
            f.append(fx)
    for k in real_kex:
        fk = catalog.classify_ssh_kex(k)
        if fk.classical_status in ("weak", "disallowed"):
            f.append(fk)
    seen = set()
    for h in r.host_key_algorithms:
        base = h.replace("-cert-v01@openssh.com", "")
        fam = ("ed25519" if "ed25519" in base else "rsa" if "rsa" in base
               else "ecdsa" if "ecdsa" in base else base)
        if fam in seen:
            continue
        seen.add(fam)
        # Prefer the SHA-2 form of RSA for the family entry; ssh-rsa (SHA-1) is reported separately.
        if fam == "rsa" and base == "ssh-rsa":
            sha2 = [x for x in r.host_key_algorithms if x.startswith("rsa-sha2-")]
            if sha2:
                h = sha2[0]
        f.append(catalog.classify_ssh_hostkey(h))
    if "ssh-rsa" in r.host_key_algorithms and not any(x.algorithm == "ssh-rsa" for x in f):
        f.append(catalog.classify_ssh_hostkey("ssh-rsa"))
    weak_ciphers = [c for c in r.ciphers if any(w in c for w in ("3des", "arcfour", "rc4", "blowfish", "cast128", "-cbc"))]
    if weak_ciphers:
        f.append(Finding("symmetric", ", ".join(weak_ciphers), False, "weak",
                         note="Weak or CBC-mode ciphers offered. Disable regardless of quantum."))
    else:
        f.append(Finding("symmetric", ", ".join(c for c in r.ciphers if "gcm" in c or "chacha" in c) or ", ".join(r.ciphers),
                         False, "ok", note="AEAD ciphers. Not broken by Shor."))
    # HMAC-SHA-1 as a MAC is still approved (SP 800-131A); MD5 and 96-bit truncated MACs are not.
    weak_macs = [m for m in r.macs if ("md5" in m or "-96" in m)]
    if weak_macs:
        f.append(Finding("hash", ", ".join(weak_macs), False, "weak",
                         note="MD5 or truncated MACs offered. Disable regardless of quantum."))
    return f
