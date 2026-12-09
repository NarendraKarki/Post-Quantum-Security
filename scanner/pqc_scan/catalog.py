"""Algorithm catalogue.

Classifies the algorithms a scan observes against:

- NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final
  version published 27 October 2026. Every approved quantum-vulnerable
  public-key algorithm (RSA, finite-field and elliptic-curve Diffie-Hellman,
  ECDSA, EdDSA, at every approved key size) is deprecated after 2030 and
  disallowed under NIST standards and guidelines after 2035.
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), published
  13 August 2024. FIPS 206 (FN-DSA) is in development.
- NIST SP 800-131A rev. 2 for the classical (pre-quantum) status of weak
  parameters: RSA and DH below 2048 bits, SHA-1 signatures, 3DES, RC4.
- RFC 8996 (TLS 1.0 and 1.1 deprecated).

Terminology used in results:

- quantum_vulnerable: True when a cryptographically relevant quantum computer
  running Shor's algorithm would break the algorithm. Symmetric ciphers and
  hashes are not in this category: Grover's algorithm reduces their margin
  but does not break them at the sizes in use.
- hndl: "harvest now, decrypt later" exposure. Only KEY ESTABLISHMENT carries
  it: traffic recorded today can be opened once the key exchange is broken.
  Signatures do not have retroactive exposure; a forgery needs the quantum
  computer at the time of the attack.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Optional

NIST_DEPRECATED = "after 2030"
NIST_DISALLOWED = "after 2035"
NIST_REF = "NIST IR 8547 (final, 27 Oct 2026)"

KEM_REPLACEMENT = "ML-KEM (FIPS 203); in TLS today: hybrid X25519MLKEM768"
SIG_REPLACEMENT = "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); FN-DSA (FIPS 206) in development"


@dataclass
class Finding:
    """One observed algorithm and its assessment."""

    component: str            # key_exchange | authentication | signature | symmetric | hash | protocol
    algorithm: str            # as observed, normalised
    quantum_vulnerable: Optional[bool]   # None = not applicable / unknown
    classical_status: str     # ok | weak | disallowed | unknown
    hndl: Optional[bool] = None          # harvest-now-decrypt-later exposure (key exchange only)
    nist_deprecated: str = ""
    nist_disallowed: str = ""
    replacement: str = ""
    note: str = ""
    reference: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# TLS supported groups (IANA "TLS Supported Groups" registry)
# --------------------------------------------------------------------------

TLS_GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    # Hybrid post-quantum groups (draft-ietf-tls-ecdhe-mlkem; codepoints as
    # deployed by major browsers, CDNs and OpenSSL 3.5).
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    # Pure ML-KEM codepoints (draft-ietf-tls-mlkem).
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    # Earlier Kyber draft codepoint seen on some servers (superseded).
    0x6399: "X25519Kyber768Draft00",
}

PQ_GROUPS = {"SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024",
             "MLKEM512", "MLKEM768", "MLKEM1024", "X25519Kyber768Draft00"}
HYBRID_PQ_GROUPS = {"SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024",
                    "X25519Kyber768Draft00"}


def classify_tls_group(name: str) -> Finding:
    """Classify the TLS key-exchange group that was negotiated."""
    if name in PQ_GROUPS:
        hybrid = name in HYBRID_PQ_GROUPS
        note = ("Hybrid post-quantum key exchange: ML-KEM combined with a classical "
                "curve. Recorded traffic is protected against a future quantum computer."
                if hybrid else "Pure ML-KEM key exchange.")
        if name == "X25519Kyber768Draft00":
            note = ("Pre-standard Kyber draft. Superseded by X25519MLKEM768; "
                    "upgrade the server's TLS stack.")
        return Finding("key_exchange", name, False, "ok", hndl=False, note=note,
                       reference="FIPS 203; draft-ietf-tls-ecdhe-mlkem")
    if name.startswith("ffdhe"):
        return Finding("key_exchange", name, True, "ok", hndl=True,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=KEM_REPLACEMENT,
                       note="Finite-field Diffie-Hellman. Broken by Shor's algorithm.",
                       reference=NIST_REF)
    if name in ("secp256r1", "secp384r1", "secp521r1", "X25519", "X448"):
        return Finding("key_exchange", name, True, "ok", hndl=True,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=KEM_REPLACEMENT,
                       note="Elliptic-curve Diffie-Hellman. Broken by Shor's algorithm.",
                       reference=NIST_REF)
    return Finding("key_exchange", name, None, "unknown", hndl=None,
                   note="Group not in the catalogue; check the IANA registry.")


# --------------------------------------------------------------------------
# TLS 1.2 cipher-suite names (OpenSSL form) -> key exchange, authentication,
# symmetric cipher.
# --------------------------------------------------------------------------

def parse_tls12_suite(name: str) -> dict:
    """Split an OpenSSL-style TLS 1.2 cipher suite name into parts.

    Examples: ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES128-SHA, AES256-GCM-SHA384
    (static RSA key transport), ECDHE-ECDSA-CHACHA20-POLY1305.
    """
    up = name.upper()
    if up.startswith("ECDHE-") or up.startswith("ECDH-"):
        kex = "ECDHE" if up.startswith("ECDHE-") else "ECDH (static)"
    elif up.startswith("DHE-") or up.startswith("EDH-"):
        kex = "DHE"
    elif up.startswith("DH-"):
        kex = "DH (static)"
    elif "PSK" in up and "ECDHE" not in up and "DHE" not in up:
        kex = "PSK"
    elif up.startswith("SRP-"):
        kex = "SRP"
    else:
        kex = "RSA key transport"

    if "-ECDSA-" in up or up.startswith("ECDHE-ECDSA") or up.startswith("ECDH-ECDSA"):
        auth = "ECDSA"
    elif "-RSA-" in up or kex == "RSA key transport" or up.startswith("ECDH-RSA"):
        auth = "RSA"
    elif "-DSS-" in up:
        auth = "DSA"
    elif "PSK" in up:
        auth = "PSK"
    else:
        auth = "unknown"
    return {"kex": kex, "auth": auth, "symmetric": parse_symmetric(up)}


def parse_symmetric(suite_upper: str) -> str:
    s = suite_upper.replace("_", "-")
    if "AES-256" in s or "AES256" in s:
        mode = "GCM" if "GCM" in s else ("CCM" if "CCM" in s else "CBC")
        return f"AES-256-{mode}"
    if "AES-128" in s or "AES128" in s:
        mode = "GCM" if "GCM" in s else ("CCM" if "CCM" in s else "CBC")
        return f"AES-128-{mode}"
    if "CHACHA20" in s:
        return "ChaCha20-Poly1305"
    if "3DES" in s or "DES-CBC3" in s:
        return "3DES"
    if "RC4" in s:
        return "RC4"
    if "ARIA" in s:
        return "ARIA"
    if "CAMELLIA" in s:
        return "Camellia"
    if "NULL" in s:
        return "NULL"
    return "unknown"


def classify_symmetric(name: str) -> Finding:
    if name.startswith("AES-256") or name == "ChaCha20-Poly1305":
        return Finding("symmetric", name, False, "ok",
                       note="Not broken by Shor. 256-bit keys keep a comfortable margin against Grover.",
                       reference="NIST IR 8547, section on symmetric algorithms")
    if name.startswith("AES-128"):
        note = ("Not broken by Shor. Grover's algorithm halves the effective key length "
                "in theory; NIST keeps AES-128 approved. Prefer AES-256 for data that must "
                "stay confidential for decades.")
        if name.endswith("CBC"):
            note += " CBC mode: prefer an AEAD mode (GCM) regardless of quantum."
        return Finding("symmetric", name, False, "ok", note=note, reference="NIST IR 8547")
    if name == "3DES":
        return Finding("symmetric", name, False, "disallowed",
                       note="3DES is disallowed for new use (NIST SP 800-131A rev. 2). Replace regardless of quantum.")
    if name in ("RC4", "NULL"):
        return Finding("symmetric", name, False, "disallowed",
                       note="Insecure cipher. Replace regardless of quantum.")
    if name in ("ARIA", "Camellia"):
        return Finding("symmetric", name, False, "ok",
                       note="Symmetric cipher, not broken by Shor. Not a NIST-approved algorithm.")
    return Finding("symmetric", name, None, "unknown")


def classify_tls_version(version: str) -> Finding:
    v = (version or "").upper().replace(" ", "")
    if v in ("TLSV1.3",):
        return Finding("protocol", "TLS 1.3", None, "ok",
                       note="Current protocol. Supports hybrid post-quantum key exchange.")
    if v in ("TLSV1.2",):
        return Finding("protocol", "TLS 1.2", None, "ok",
                       note="Acceptable. Post-quantum key exchange in TLS is defined for TLS 1.3; plan the move.")
    if v in ("TLSV1.1", "TLSV1", "TLSV1.0"):
        return Finding("protocol", version, None, "disallowed",
                       note="TLS 1.0 and 1.1 are deprecated (RFC 8996). Disable regardless of quantum.")
    if v.startswith("SSL"):
        return Finding("protocol", version, None, "disallowed",
                       note="SSL is obsolete. Disable immediately.")
    return Finding("protocol", version, None, "unknown")


# --------------------------------------------------------------------------
# Public keys and signatures (certificates, SSH host keys)
# --------------------------------------------------------------------------

def classify_public_key(key_type: str, bits: Optional[int] = None,
                        curve: Optional[str] = None,
                        component: str = "authentication") -> Finding:
    """Classify a public key by type. key_type: RSA | EC | Ed25519 | Ed448 | DSA | other."""
    kt = key_type.upper()
    if kt == "RSA":
        if bits is None:
            status, label, note = "ok", "RSA (size not visible)", "RSA. Broken by Shor's algorithm."
        else:
            status = "ok" if bits >= 2048 else "disallowed"
            label, note = f"RSA-{bits}", f"RSA-{bits}. Broken by Shor's algorithm."
            if status == "disallowed":
                note += " Below 2048 bits is already disallowed classically (SP 800-131A)."
        return Finding(component, label, True, status,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT, note=note, reference=NIST_REF)
    if kt in ("EC", "ECDSA"):
        name = f"ECDSA {curve}" if curve else "ECDSA"
        return Finding(component, name, True, "ok",
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT,
                       note="Elliptic-curve signature. Broken by Shor's algorithm.",
                       reference=NIST_REF)
    if kt in ("ED25519", "ED448"):
        return Finding(component, key_type, True, "ok",
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT,
                       note="EdDSA signature. Broken by Shor's algorithm. Included in the final IR 8547 schedule.",
                       reference=NIST_REF)
    if kt == "DSA":
        return Finding(component, f"DSA-{bits}" if bits else "DSA", True, "disallowed",
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT,
                       note="DSA is no longer approved for signature generation (FIPS 186-5).",
                       reference=NIST_REF)
    if kt.startswith("ML-DSA") or kt.startswith("SLH-DSA") or kt.startswith("FN-DSA"):
        return Finding(component, key_type, False, "ok",
                       note="Post-quantum signature algorithm.", reference="FIPS 204 / FIPS 205 / FIPS 206")
    return Finding(component, key_type, None, "unknown")


def classify_signature_algorithm(name: str) -> Finding:
    """Classify the algorithm that SIGNED a certificate (issuer's algorithm)."""
    n = (name or "").lower()
    hash_part = ""
    for h in ("sha512", "sha384", "sha256", "sha224", "sha1", "md5"):
        if h in n.replace("-", ""):
            hash_part = h.upper().replace("SHA", "SHA-")
            break
    if "rsa" in n:
        algo = "RSA-PSS" if "pss" in n else "RSA PKCS#1 v1.5"
        label = f"{algo} with {hash_part}" if hash_part else algo
        status = "disallowed" if hash_part in ("SHA-1", "MD5") else "ok"
        note = "Broken by Shor's algorithm."
        if status == "disallowed":
            note += f" {hash_part} signatures are disallowed classically."
        return Finding("signature", label, True, status,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT, note=note, reference=NIST_REF)
    if "ecdsa" in n:
        label = f"ECDSA with {hash_part}" if hash_part else "ECDSA"
        status = "disallowed" if hash_part in ("SHA-1", "MD5") else "ok"
        return Finding("signature", label, True, status,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT, note="Broken by Shor's algorithm.", reference=NIST_REF)
    if "ed25519" in n or "ed448" in n:
        return Finding("signature", name, True, "ok",
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement=SIG_REPLACEMENT, note="EdDSA. Broken by Shor's algorithm.", reference=NIST_REF)
    if "ml-dsa" in n or "slh-dsa" in n or "dilithium" in n or "sphincs" in n:
        return Finding("signature", name, False, "ok", note="Post-quantum signature.",
                       reference="FIPS 204 / FIPS 205")
    return Finding("signature", name or "unknown", None, "unknown")


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------

SSH_PQ_KEX_PREFIXES = ("mlkem768x25519", "mlkem1024nistp384", "mlkem768nistp256",
                       "sntrup761x25519", "sntrup4591761x25519")


def classify_ssh_kex(name: str) -> Finding:
    n = name.lower()
    if n.startswith(SSH_PQ_KEX_PREFIXES):
        note = "Hybrid post-quantum key exchange (ML-KEM or sntrup761 combined with X25519 or a NIST curve)."
        if n.startswith("sntrup"):
            note += " sntrup761 predates the NIST standard; OpenSSH now defaults to mlkem768x25519-sha256."
        return Finding("key_exchange", name, False, "ok", hndl=False, note=note,
                       reference="OpenSSH release notes; draft-ietf-sshm-mlkem-hybrid-kex")
    if n.startswith("curve25519") or n.startswith("ecdh-sha2"):
        return Finding("key_exchange", name, True, "ok", hndl=True,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement="mlkem768x25519-sha256 (OpenSSH 9.9 and later)",
                       note="Elliptic-curve Diffie-Hellman. Broken by Shor's algorithm.", reference=NIST_REF)
    if n.startswith("diffie-hellman-group"):
        weak = "group1-" in n or "group14-sha1" in n or n.endswith("sha1")
        return Finding("key_exchange", name, True, "weak" if weak else "ok", hndl=True,
                       nist_deprecated=NIST_DEPRECATED, nist_disallowed=NIST_DISALLOWED,
                       replacement="mlkem768x25519-sha256 (OpenSSH 9.9 and later)",
                       note="Finite-field Diffie-Hellman. Broken by Shor's algorithm."
                            + (" Weak group or SHA-1; disable regardless of quantum." if weak else ""),
                       reference=NIST_REF)
    if n.startswith("ext-info") or n.startswith("kex-strict"):
        return Finding("key_exchange", name, None, "ok", note="Protocol extension marker, not a key exchange.")
    return Finding("key_exchange", name, None, "unknown")


def classify_ssh_hostkey(name: str) -> Finding:
    n = name.lower()
    base = n.replace("-cert-v01@openssh.com", "")
    if base.startswith("ssh-ed25519"):
        f = classify_public_key("Ed25519", component="authentication")
    elif base.startswith("rsa-sha2-") or base == "ssh-rsa":
        f = classify_public_key("RSA", bits=None, component="authentication")
        f.algorithm = name
        if base == "ssh-rsa":
            f.classical_status = "disallowed"
            f.note += " ssh-rsa uses SHA-1 signatures; disabled by default in OpenSSH 8.8 and later."
        else:
            f.note = "RSA host key (SHA-2 signature). Key size is not visible in KEXINIT. Broken by Shor's algorithm."
    elif base.startswith("ecdsa-sha2-nistp"):
        f = classify_public_key("EC", curve=base.replace("ecdsa-sha2-", ""), component="authentication")
    elif base.startswith("ssh-dss"):
        f = classify_public_key("DSA", component="authentication")
    elif base.startswith("sk-"):
        f = Finding("authentication", name, True, "ok", nist_deprecated=NIST_DEPRECATED,
                    nist_disallowed=NIST_DISALLOWED, replacement=SIG_REPLACEMENT,
                    note="FIDO security-key host key type; underlying ECDSA or Ed25519 is quantum-vulnerable.",
                    reference=NIST_REF)
    else:
        f = Finding("authentication", name, None, "unknown")
    f.algorithm = name
    if f.quantum_vulnerable:
        f.replacement = ("No post-quantum SSH host-key algorithm is shipped in mainstream SSH "
                         "implementations yet (as of December 2026). Track OpenSSH release notes; "
                         "plan for ML-DSA host keys.")
    return f


def export_catalogue_rows() -> list[dict]:
    """Rows for data/algorithm_map.csv - a human-readable summary of the rules above."""
    rows = []
    for g in ("X25519", "secp256r1", "secp384r1", "ffdhe2048", "X25519MLKEM768",
              "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768"):
        rows.append(("TLS key exchange", classify_tls_group(g)))
    rows.append(("TLS key exchange", Finding("key_exchange", "RSA key transport (TLS 1.2 static RSA)", True, "weak",
                                             hndl=True, nist_deprecated=NIST_DEPRECATED,
                                             nist_disallowed=NIST_DISALLOWED, replacement=KEM_REPLACEMENT,
                                             note="No forward secrecy: one private key opens every recorded session.",
                                             reference=NIST_REF)))
    for kt, bits, curve in (("RSA", 2048, None), ("RSA", 3072, None), ("RSA", 4096, None), ("RSA", 1024, None),
                            ("EC", None, "secp256r1"), ("EC", None, "secp384r1"),
                            ("Ed25519", None, None), ("Ed448", None, None), ("DSA", 1024, None)):
        rows.append(("Public key / signature", classify_public_key(kt, bits, curve)))
    for s in ("sha256WithRSAEncryption", "RSASSA-PSS", "ecdsa-with-SHA256", "sha1WithRSAEncryption", "ED25519"):
        rows.append(("Certificate signature", classify_signature_algorithm(s)))
    for s in ("AES-256-GCM", "AES-128-GCM", "AES-128-CBC", "ChaCha20-Poly1305", "3DES", "RC4"):
        rows.append(("Symmetric", classify_symmetric(s)))
    for v in ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"):
        rows.append(("Protocol", classify_tls_version(v)))
    for k in ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
              "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", "diffie-hellman-group1-sha1"):
        rows.append(("SSH key exchange", classify_ssh_kex(k)))
    for h in ("ssh-ed25519", "rsa-sha2-256", "ssh-rsa", "ecdsa-sha2-nistp256"):
        rows.append(("SSH host key", classify_ssh_hostkey(h)))
    out = []
    for cat, f in rows:
        d = f.to_dict()
        d = {"category": cat, **d}
        out.append(d)
    return out
