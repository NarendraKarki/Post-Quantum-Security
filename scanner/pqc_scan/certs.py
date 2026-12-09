"""Certificate parsing (DER or PEM, from a live handshake or from files)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from . import catalog
from .catalog import Finding


@dataclass
class CertInfo:
    subject: str = ""
    issuer: str = ""
    key_type: str = ""
    key_bits: Optional[int] = None
    curve: Optional[str] = None
    signature_algorithm: str = ""
    not_before: str = ""
    not_after: str = ""
    expired: bool = False
    days_to_expiry: Optional[int] = None
    sans: list[str] = field(default_factory=list)
    self_signed: bool = False
    serial: str = ""


def _name(n: x509.Name) -> str:
    try:
        return n.rfc4514_string()
    except Exception:  # pragma: no cover
        return str(n)


def _validity(cert: x509.Certificate):
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return nb, na


def describe_certificate(cert: x509.Certificate) -> CertInfo:
    info = CertInfo(subject=_name(cert.subject), issuer=_name(cert.issuer),
                    serial=format(cert.serial_number, "x"))
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        info.key_type, info.key_bits = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        info.key_type, info.curve, info.key_bits = "EC", pk.curve.name, pk.curve.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        info.key_type = "Ed25519"
    elif isinstance(pk, ed448.Ed448PublicKey):
        info.key_type = "Ed448"
    elif isinstance(pk, dsa.DSAPublicKey):
        info.key_type, info.key_bits = "DSA", pk.key_size
    else:
        info.key_type = pk.__class__.__name__.replace("PublicKey", "") or "unknown"

    try:
        info.signature_algorithm = cert.signature_algorithm_oid._name
    except AttributeError:  # pragma: no cover
        info.signature_algorithm = cert.signature_algorithm_oid.dotted_string

    nb, na = _validity(cert)
    now = datetime.now(timezone.utc)
    info.not_before, info.not_after = nb.date().isoformat(), na.date().isoformat()
    info.expired = na < now
    info.days_to_expiry = (na - now).days

    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        info.sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass
    info.self_signed = cert.subject == cert.issuer
    return info


def describe_certificate_der(der: bytes) -> CertInfo:
    return describe_certificate(x509.load_der_x509_certificate(der))


def load_certificates(path: str) -> list[tuple[str, x509.Certificate]]:
    """Load one or many certificates from a file or a directory (PEM or DER)."""
    out = []
    paths = []
    if os.path.isdir(path):
        for root, _, files in os.walk(path):
            for fn in sorted(files):
                if fn.lower().endswith((".pem", ".crt", ".cer", ".der", ".cert")):
                    paths.append(os.path.join(root, fn))
    else:
        paths.append(path)
    for p in paths:
        with open(p, "rb") as fh:
            data = fh.read()
        if b"-----BEGIN CERTIFICATE-----" in data:
            try:
                certs = x509.load_pem_x509_certificates(data)
            except AttributeError:  # older cryptography
                certs = [x509.load_pem_x509_certificate(data)]
            for i, c in enumerate(certs):
                out.append((f"{p}#{i}" if len(certs) > 1 else p, c))
        else:
            try:
                out.append((p, x509.load_der_x509_certificate(data)))
            except ValueError:
                continue
    return out


def assess_certificate(info: CertInfo) -> list[Finding]:
    f = [catalog.classify_public_key(info.key_type, info.key_bits, info.curve, component="authentication"),
         catalog.classify_signature_algorithm(info.signature_algorithm)]
    if info.expired:
        f.append(Finding("protocol", "certificate validity", None, "disallowed",
                         note=f"Certificate expired on {info.not_after}."))
    return f
