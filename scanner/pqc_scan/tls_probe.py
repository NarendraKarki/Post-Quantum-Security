"""Raw TLS 1.3 ClientHello probe.

Python's ssl module (before 3.13, or when linked against an OpenSSL older
than 3.5) cannot offer or report post-quantum key-exchange groups. This
module builds a TLS 1.3 ClientHello by hand that offers the hybrid groups
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 alongside X25519 and
the NIST curves, sends it, and reads the ServerHello (or HelloRetryRequest)
to see which group the server selects.

The handshake is deliberately not completed: the ML-KEM key share is a
well-formed encapsulation key with random coefficients, not a real key, so
the connection fails after ServerHello. By then the answer is known. No data
is sent to the application layer and nothing is written to the server.

Only the group selection and the TLS version are read. Nothing is
decrypted.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass
from typing import Optional

from .catalog import TLS_GROUPS

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

GROUP_X25519MLKEM768 = 0x11EC
GROUP_SECP256R1MLKEM768 = 0x11EB
GROUP_SECP384R1MLKEM1024 = 0x11ED
GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018

OFFERED_GROUPS = [GROUP_X25519MLKEM768, GROUP_SECP256R1MLKEM768, GROUP_SECP384R1MLKEM1024,
                  GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]

MLKEM_Q = 3329
MLKEM768_K = 3
MLKEM_N = 256
MLKEM768_EK_LEN = 384 * MLKEM768_K + 32   # 1184


@dataclass
class ProbeResult:
    ok: bool
    tls13: Optional[bool] = None
    selected_group: Optional[int] = None
    selected_group_name: Optional[str] = None
    hello_retry: bool = False
    cipher_suite: Optional[int] = None
    tls12_kex: Optional[str] = None     # from ServerKeyExchange when TLS 1.2 was negotiated
    error: str = ""

    @property
    def pq_hybrid(self) -> Optional[bool]:
        """True if the server chose a post-quantum (hybrid) group; None if undetermined."""
        if not self.ok or not self.tls13:
            return None if not self.ok else False
        if self.selected_group is None:
            return None
        return self.selected_group in (GROUP_X25519MLKEM768, GROUP_SECP256R1MLKEM768,
                                       GROUP_SECP384R1MLKEM1024, 0x0200, 0x0201, 0x0202, 0x6399)


# --------------------------------------------------------------------------
# Key shares
# --------------------------------------------------------------------------

def mlkem768_fake_encapsulation_key(rng=os.urandom) -> bytes:
    """A byte string with the exact shape of an ML-KEM-768 encapsulation key.

    FIPS 203 requires the server to check that every packed coefficient is
    below q = 3329 before encapsulating. Random bytes would fail that check
    and the server would abort with illegal_parameter instead of answering.
    So the coefficients are drawn below q and packed as 12-bit values
    (ByteEncode_12), followed by the 32-byte seed rho.
    """
    coeffs = []
    needed = MLKEM_N * MLKEM768_K
    while len(coeffs) < needed:
        chunk = rng(2 * (needed - len(coeffs)))
        for i in range(0, len(chunk), 2):
            v = ((chunk[i] | (chunk[i + 1] << 8)) & 0x0FFF)
            if v < MLKEM_Q:
                coeffs.append(v)
            if len(coeffs) == needed:
                break
    out = bytearray()
    for i in range(0, needed, 2):
        a, b = coeffs[i], coeffs[i + 1]
        out.append(a & 0xFF)
        out.append(((a >> 8) & 0x0F) | ((b & 0x0F) << 4))
        out.append((b >> 4) & 0xFF)
    out += rng(32)
    if len(out) != MLKEM768_EK_LEN:
        raise RuntimeError("internal error: ML-KEM-768 key share has the wrong length")
    return bytes(out)


def unpack_12bit(data: bytes) -> list[int]:
    """Inverse of the 12-bit packing above (used by the tests)."""
    vals = []
    for i in range(0, len(data), 3):
        b0, b1, b2 = data[i], data[i + 1], data[i + 2]
        vals.append(b0 | ((b1 & 0x0F) << 8))
        vals.append((b1 >> 4) | (b2 << 4))
    return vals


def x25519_fake_public_key(rng=os.urandom) -> bytes:
    return rng(32)


# --------------------------------------------------------------------------
# ClientHello construction
# --------------------------------------------------------------------------

def _u8(x): return struct.pack("!B", x)
def _u16(x): return struct.pack("!H", x)
def _u24(x): return struct.pack("!I", x)[1:]
def _vec8(b): return _u8(len(b)) + b
def _vec16(b): return _u16(len(b)) + b


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _vec16(body)


def build_client_hello(server_name: str, rng=os.urandom) -> bytes:
    """A TLS 1.3 ClientHello record offering hybrid PQ groups first."""
    random_bytes = rng(32)
    session_id = rng(32)

    cipher_suites = b"".join(_u16(c) for c in (
        0x1301, 0x1302, 0x1303,                       # TLS 1.3
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,  # TLS 1.2 ECDHE AEAD
        0x009E, 0x009F,                               # TLS 1.2 DHE AEAD
        0x009C, 0x009D, 0x002F, 0x0035))              # TLS 1.2 static RSA (so RSA-only servers answer)

    groups_body = _vec16(b"".join(_u16(g) for g in OFFERED_GROUPS))

    ks_entries = b""
    ks_entries += _u16(GROUP_X25519MLKEM768) + _vec16(
        mlkem768_fake_encapsulation_key(rng) + x25519_fake_public_key(rng))
    ks_entries += _u16(GROUP_X25519) + _vec16(x25519_fake_public_key(rng))
    key_share_body = _vec16(ks_entries)

    sig_algs = b"".join(_u16(s) for s in (
        0x0403, 0x0804, 0x0401, 0x0807, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0808, 0x0603))
    sig_algs_body = _vec16(sig_algs)

    extensions = b""
    if server_name and not _looks_like_ip(server_name):
        sni = _u8(0) + _vec16(server_name.encode("idna"))
        extensions += _ext(0x0000, _vec16(sni))
    extensions += _ext(0x000A, groups_body)                       # supported_groups
    extensions += _ext(0x000B, _vec8(_u8(0)))                     # ec_point_formats: uncompressed
    extensions += _ext(0x000D, sig_algs_body)                     # signature_algorithms
    extensions += _ext(0x002B, _vec8(_u16(0x0304) + _u16(0x0303)))  # supported_versions: 1.3, 1.2
    extensions += _ext(0x002D, _vec8(_u8(1)))                     # psk_key_exchange_modes: psk_dhe_ke
    extensions += _ext(0x0033, key_share_body)                    # key_share

    body = (_u16(0x0303) + random_bytes + _vec8(session_id)
            + _vec16(cipher_suites) + _vec8(b"\x00") + _vec16(extensions))
    handshake = _u8(0x01) + _u24(len(body)) + body
    record = _u8(0x16) + _u16(0x0301) + _vec16(handshake)
    return record


def _looks_like_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# ServerHello parsing
# --------------------------------------------------------------------------

def parse_server_hello(hs: bytes) -> ProbeResult:
    """Parse a ServerHello handshake message body (after the 4-byte header)."""
    try:
        pos = 0
        legacy_version = struct.unpack("!H", hs[pos:pos + 2])[0]
        pos += 2
        srandom = hs[pos:pos + 32]
        pos += 32
        sid_len = hs[pos]
        pos += 1 + sid_len
        cipher = struct.unpack("!H", hs[pos:pos + 2])[0]
        pos += 2
        pos += 1  # compression
        res = ProbeResult(ok=True, cipher_suite=cipher, hello_retry=(srandom == HRR_RANDOM))
        tls13 = False
        if pos + 2 <= len(hs):
            ext_len = struct.unpack("!H", hs[pos:pos + 2])[0]
            pos += 2
            end = pos + ext_len
            while pos + 4 <= end:
                et, el = struct.unpack("!HH", hs[pos:pos + 4])
                pos += 4
                ed = hs[pos:pos + el]
                pos += el
                if et == 0x002B and len(ed) >= 2:
                    tls13 = struct.unpack("!H", ed[:2])[0] == 0x0304
                elif et == 0x0033 and len(ed) >= 2:
                    res.selected_group = struct.unpack("!H", ed[:2])[0]
        res.tls13 = tls13 or legacy_version == 0x0304
        if res.selected_group is not None:
            res.selected_group_name = TLS_GROUPS.get(res.selected_group, f"0x{res.selected_group:04X}")
        return res
    except (struct.error, IndexError) as exc:
        return ProbeResult(ok=False, error=f"malformed ServerHello: {exc}")


ALERT_DESCRIPTIONS = {
    40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
    112: "unrecognized_name", 120: "no_application_protocol",
}


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _handshake_messages(sock: socket.socket, max_records: int = 32):
    """Yield (type, body) for each handshake message the server sends, until it stops
    or an alert arrives (raised as ConnectionError)."""
    buf = b""
    for _ in range(max_records):
        header = _read_exact(sock, 5)
        ctype = header[0]
        rlen = struct.unpack("!H", header[3:5])[0]
        payload = _read_exact(sock, rlen)
        if ctype == 0x15 and len(payload) >= 2:
            raise ConnectionError(f"server sent alert {ALERT_DESCRIPTIONS.get(payload[1], payload[1])}")
        if ctype != 0x16:
            continue
        buf += payload
        while len(buf) >= 4:
            htype = buf[0]
            hlen = struct.unpack("!I", b"\x00" + buf[1:4])[0]
            if len(buf) < 4 + hlen:
                break
            body, buf = buf[4:4 + hlen], buf[4 + hlen:]
            yield htype, body


ECDHE_SUITES = {0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8}
DHE_SUITES = {0x009E, 0x009F}


def parse_server_key_exchange(body: bytes, cipher_suite: Optional[int] = None) -> Optional[str]:
    """Name the group in a TLS 1.2 ServerKeyExchange (ECDHE named curve or DHE prime size).

    The message layout depends on the negotiated cipher suite, so pass it when known.
    Without it, an ECDHE named-curve layout is assumed first.
    """
    try:
        if cipher_suite in DHE_SUITES:
            plen = struct.unpack("!H", body[0:2])[0]        # uint16 p_len, p, g, Ys
            return f"DHE {plen * 8}-bit prime"
        if body[0] == 3:                                    # named_curve
            g = struct.unpack("!H", body[1:3])[0]
            return TLS_GROUPS.get(g, f"curve 0x{g:04X}")
        if body[0] in (1, 2):                               # explicit curve parameters (obsolete)
            return "explicit EC parameters (obsolete)"
        if cipher_suite is None:
            plen = struct.unpack("!H", body[0:2])[0]
            if 64 <= plen <= 2048:
                return f"DHE {plen * 8}-bit prime"
    except (IndexError, struct.error):
        pass
    return None


def probe(host: str, port: int = 443, timeout: float = 6.0,
          server_name: Optional[str] = None) -> ProbeResult:
    """Send the ClientHello and report what the server selected."""
    sni = server_name or host
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(build_client_hello(sni))
            result: Optional[ProbeResult] = None
            for htype, body in _handshake_messages(sock):
                if result is None:
                    if htype != 0x02:
                        return ProbeResult(ok=False, error=f"unexpected handshake type {htype}")
                    result = parse_server_hello(body)
                    if not result.ok or result.tls13:
                        return result
                    continue           # TLS 1.2: keep reading for ServerKeyExchange
                if htype == 0x0C:      # ServerKeyExchange
                    result.tls12_kex = parse_server_key_exchange(body, result.cipher_suite)
                    return result
                if htype == 0x0E:      # ServerHelloDone without SKE: static RSA key transport
                    result.tls12_kex = result.tls12_kex or "RSA key transport"
                    return result
            if result is not None:
                return result
            return ProbeResult(ok=False, error="no ServerHello received")
    except (OSError, ConnectionError) as exc:
        return ProbeResult(ok=False, error=str(exc) or exc.__class__.__name__)
