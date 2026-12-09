"""TLS endpoint scan using the standard library ssl module plus the raw probe.

What is observed:
- negotiated protocol version and cipher suite (ssl module)
- the leaf certificate: public key type and size, signature algorithm,
  validity, subject, issuer, SANs (cryptography library)
- whether TLS 1.0 / 1.1 are still accepted (optional extra connections)
- whether static RSA key transport is still accepted on TLS 1.2 (optional)
- which key-exchange group the server selects when hybrid post-quantum
  groups are offered (raw ClientHello probe, see tls_probe.py)

Nothing is written to the server. Certificate validation is turned off on
purpose so that internal and self-signed endpoints can be inventoried; this
tool does not vouch for a certificate's trust chain.
"""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass, field
from typing import Optional

from . import catalog
from .catalog import Finding
from .certs import CertInfo, describe_certificate_der
from .tls_probe import ProbeResult
from .tls_probe import probe as pq_probe

TLS13_SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
                0x1303: "TLS_CHACHA20_POLY1305_SHA256"}


@dataclass
class TlsScan:
    host: str
    port: int
    ok: bool = False
    error: str = ""
    protocol: str = ""
    cipher_suite: str = ""
    cipher_bits: Optional[int] = None
    key_exchange: str = ""          # as determined (group name for 1.3, kex family for 1.2)
    key_exchange_source: str = ""   # "probe" | "cipher-suite" | "unknown"
    authentication: str = ""        # RSA / ECDSA / Ed25519 ... from certificate key
    certificate: Optional[CertInfo] = None
    legacy_tls10: Optional[bool] = None
    legacy_tls11: Optional[bool] = None
    static_rsa_kex: Optional[bool] = None
    chain_trusted: Optional[bool] = None   # None = not checked (--no-verify)
    chain_error: str = ""
    probe: Optional[ProbeResult] = None
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _context(min_version=None, max_version=None, ciphers: Optional[str] = None,
             verify: bool = True) -> ssl.SSLContext:
    """Client context. verify=True uses the system trust store. verify=False is used only
    (a) after a verified handshake has failed, so the failure is recorded as a finding and the
    endpoint can still be inventoried, and (b) for the capability checks (legacy protocol and
    static-RSA acceptance), which read what the server offers and never carry application data."""
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Deliberate, see the docstring: used only after a verified handshake failed (the failure is
        # recorded as a finding) and for capability checks that carry no application data.
        ctx.check_hostname = False  # nosemgrep
        ctx.verify_mode = ssl.CERT_NONE  # nosemgrep
    if min_version is not None:
        try:
            ctx.minimum_version = min_version
        except (ValueError, ssl.SSLError):
            pass
    if max_version is not None:
        try:
            ctx.maximum_version = max_version
        except (ValueError, ssl.SSLError):
            pass
    if ciphers:
        try:
            # Deliberate: a capability check offers one specific, possibly legacy, suite set to see
            # whether the server accepts it. This is measurement; no application data is sent.
            ctx.set_ciphers(ciphers)  # nosemgrep: python.lang.security.audit.insecure-transport.ssl.no-set-ciphers.no-set-ciphers
        except ssl.SSLError:
            raise
    return ctx


def _connect(host: str, port: int, timeout: float, sni: str, ctx: ssl.SSLContext):
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return ctx.wrap_socket(sock, server_hostname=sni)


def scan_tls(host: str, port: int = 443, timeout: float = 6.0, sni: Optional[str] = None,
             legacy_checks: bool = True, run_probe: bool = True, verify: bool = True) -> TlsScan:
    result = TlsScan(host=host, port=port)
    sni = sni or host

    # 1. Default handshake: what does the server pick for a modern client?
    #    Verified against the system trust store first; on a verification failure the
    #    handshake is repeated unverified and the failure becomes a finding.
    attempts = [True, False] if verify else [False]
    try:
        tls = None
        for attempt_verify in attempts:
            ctx = _context(verify=attempt_verify)
            try:
                # Deliberate: offer weak suites too so the report can show what the server accepts.
                # Ignored on LibreSSL. Measurement only; no application data is sent.
                ctx.set_ciphers("ALL:@SECLEVEL=0")  # nosemgrep: python.lang.security.audit.insecure-transport.ssl.no-set-ciphers.no-set-ciphers
            except ssl.SSLError:
                pass
            try:
                tls = _connect(host, port, timeout, sni, ctx)
                result.chain_trusted = True if attempt_verify else result.chain_trusted
                break
            except ssl.SSLCertVerificationError as exc:
                result.chain_trusted = False
                result.chain_error = getattr(exc, "verify_message", "") or str(exc)
                continue
        if tls is None:
            raise ssl.SSLError(result.chain_error or "handshake failed")
        with tls:
            result.protocol = tls.version() or ""
            cipher = tls.cipher()
            if cipher:
                result.cipher_suite, _, result.cipher_bits = cipher
            der = tls.getpeercert(binary_form=True)
            if der:
                result.certificate = describe_certificate_der(der)
            group = getattr(tls, "group", None)
            if callable(group):
                try:
                    g = group()
                    if g:
                        result.key_exchange = g
                        result.key_exchange_source = "ssl-module"
                except (ssl.SSLError, ValueError):
                    pass
        result.ok = True
    except (OSError, ssl.SSLError, ValueError) as exc:
        result.error = str(exc) or exc.__class__.__name__
        return result

    # 2. Raw probe: offers hybrid PQ groups and reads the server's choice.
    if run_probe:
        pr = pq_probe(host, port, timeout=timeout, server_name=sni)
        result.probe = pr
        if pr.ok and pr.tls13 and pr.selected_group_name:
            result.key_exchange = pr.selected_group_name
            result.key_exchange_source = "probe"
            if result.protocol.upper() != "TLSV1.3":
                result.notes.append(
                    f"The local ssl library ({ssl.OPENSSL_VERSION}) only negotiated {result.protocol}; "
                    "the probe negotiated TLS 1.3. Reporting TLS 1.3 as the server's capability.")
                result.protocol = "TLSv1.3"
                suite = TLS13_SUITES.get(pr.cipher_suite)
                if suite:
                    result.cipher_suite = suite
            if pr.hello_retry:
                result.notes.append(
                    f"Server answered with HelloRetryRequest asking for {pr.selected_group_name}.")
        elif pr.ok and not pr.tls13:
            if pr.tls12_kex:
                result.key_exchange = pr.tls12_kex
                result.key_exchange_source = "probe-tls12"
            result.notes.append("Server did not negotiate TLS 1.3 with the probe; "
                                "post-quantum key exchange in TLS requires TLS 1.3.")
        elif not pr.ok:
            result.notes.append(f"PQ probe inconclusive: {pr.error}")

    # 3. If still unknown, fall back to the cipher-suite family (TLS 1.2).
    if not result.key_exchange:
        if result.protocol.upper() == "TLSV1.3":
            result.key_exchange = "ECDHE (group not reported by this Python build)"
            result.key_exchange_source = "unknown"
        elif result.cipher_suite:
            parts = catalog.parse_tls12_suite(result.cipher_suite)
            result.key_exchange = parts["kex"]
            result.key_exchange_source = "cipher-suite"

    # 4. Legacy protocol checks.
    if legacy_checks:
        for label, v in (("legacy_tls10", ssl.TLSVersion.TLSv1), ("legacy_tls11", ssl.TLSVersion.TLSv1_1)):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                setattr(result, label, _accepts(host, port, timeout, sni, min_version=v, max_version=v,
                                                 ciphers="ALL:@SECLEVEL=0"))
        result.static_rsa_kex = _accepts(host, port, timeout, sni,
                                         max_version=ssl.TLSVersion.TLSv1_2, ciphers="kRSA:@SECLEVEL=0")

    result.findings = _assess(result)
    return result


def _accepts(host, port, timeout, sni, min_version=None, max_version=None, ciphers=None) -> Optional[bool]:
    """True if a handshake with these constraints succeeds, False if refused, None if the
    local TLS library cannot even offer the configuration. Capability check only: unverified
    on purpose, because the question is what the server accepts, not whether to trust it."""
    try:
        ctx = _context(min_version, max_version, ciphers, verify=False)
    except ssl.SSLError:
        return None
    try:
        with _connect(host, port, timeout, sni, ctx):
            return True
    except ssl.SSLError:
        return False
    except OSError:
        return None


def _assess(r: TlsScan) -> list[Finding]:
    f: list[Finding] = []
    f.append(catalog.classify_tls_version(r.protocol))

    kex = r.key_exchange
    if r.key_exchange_source in ("probe", "ssl-module"):
        f.append(catalog.classify_tls_group(kex))
    elif r.key_exchange_source == "probe-tls12":
        if kex.startswith("DHE"):
            fx = catalog.classify_tls_group("ffdhe2048")
            fx.algorithm = kex
        elif kex == "RSA key transport":
            fx = Finding("key_exchange", kex, True, "weak", hndl=True,
                         nist_deprecated=catalog.NIST_DEPRECATED, nist_disallowed=catalog.NIST_DISALLOWED,
                         replacement=catalog.KEM_REPLACEMENT, reference=catalog.NIST_REF,
                         note="Static RSA key exchange: no forward secrecy. One private key opens every recorded session.")
        else:
            fx = catalog.classify_tls_group(kex)
            if fx.classical_status == "unknown":
                fx = catalog.classify_tls_group("secp256r1")
                fx.algorithm = kex
        f.append(fx)
    elif r.key_exchange_source == "cipher-suite":
        if kex.startswith("ECDHE") or kex.startswith("ECDH"):
            fx = catalog.classify_tls_group("secp256r1")
            fx.algorithm = kex + " (curve not visible in TLS 1.2 cipher name)"
        elif kex.startswith("DHE") or kex.startswith("DH"):
            fx = catalog.classify_tls_group("ffdhe2048")
            fx.algorithm = kex + " (group size not visible)"
        elif kex == "RSA key transport":
            fx = Finding("key_exchange", kex, True, "weak", hndl=True,
                         nist_deprecated=catalog.NIST_DEPRECATED, nist_disallowed=catalog.NIST_DISALLOWED,
                         replacement=catalog.KEM_REPLACEMENT, reference=catalog.NIST_REF,
                         note="Static RSA key exchange: no forward secrecy. One private key opens every recorded session.")
        else:
            fx = Finding("key_exchange", kex, None, "unknown", hndl=None)
        f.append(fx)
    else:
        f.append(Finding("key_exchange", kex or "unknown", True, "unknown", hndl=True,
                         nist_deprecated=catalog.NIST_DEPRECATED, nist_disallowed=catalog.NIST_DISALLOWED,
                         replacement=catalog.KEM_REPLACEMENT, reference=catalog.NIST_REF,
                         note="Assumed classical ECDHE: no post-quantum group was observed."))

    if r.chain_trusted is False:
        f.append(Finding("protocol", "certificate chain not trusted", None, "ok",
                         note=f"Did not validate against the local trust store: {r.chain_error}. "
                              "Expected for internal CAs and self-signed endpoints; otherwise investigate."))
    if r.certificate:
        c = r.certificate
        f.append(catalog.classify_public_key(c.key_type, c.key_bits, c.curve, component="authentication"))
        f.append(catalog.classify_signature_algorithm(c.signature_algorithm))
        r.authentication = f[-2].algorithm
        if c.expired:
            f.append(Finding("protocol", "certificate validity", None, "disallowed",
                             note=f"Certificate expired on {c.not_after}."))

    if r.cipher_suite:
        f.append(catalog.classify_symmetric(catalog.parse_symmetric(r.cipher_suite.upper())))

    if r.legacy_tls10:
        f.append(Finding("protocol", "TLS 1.0 accepted", None, "disallowed",
                         note="Server still accepts TLS 1.0 (RFC 8996 deprecated). Disable."))
    if r.legacy_tls11:
        f.append(Finding("protocol", "TLS 1.1 accepted", None, "disallowed",
                         note="Server still accepts TLS 1.1 (RFC 8996 deprecated). Disable."))
    if r.static_rsa_kex and not r.key_exchange.startswith("RSA key transport"):
        f.append(Finding("key_exchange", "RSA key transport accepted (TLS 1.2)", True, "weak", hndl=True,
                         nist_deprecated=catalog.NIST_DEPRECATED, nist_disallowed=catalog.NIST_DISALLOWED,
                         replacement=catalog.KEM_REPLACEMENT, reference=catalog.NIST_REF,
                         note="Server still accepts static RSA key exchange when a client asks for it: "
                              "no forward secrecy for those sessions."))
    return f
