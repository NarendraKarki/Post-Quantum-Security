# Methodology

How pqc-scan reaches each statement it makes. Written so that a reader can reproduce or challenge any result with standard tools (openssl s_client, ssh -vv, Wireshark).

Educational tool. Not legal advice, not a compliance determination.

---

## 1. What a scan sends and reads

### 1.1 TLS endpoints

Up to five connections per target, all read-only:

| Step | Connection | What is sent | What is read |
|---|---|---|---|
| 1 | Standard handshake via Python's `ssl` module, certificate chain validated against the local trust store | A normal ClientHello | Protocol version, cipher suite, the leaf certificate (DER) |
| 1b | Only if step 1 fails validation: the same handshake without validation | A normal ClientHello | As above; the validation failure is recorded as a finding |
| 2 | Raw TLS 1.3 ClientHello built by the tool (`pqc_scan/tls_probe.py`) | See 1.2 | ServerHello or HelloRetryRequest; on TLS 1.2, ServerKeyExchange |
| 3 | Handshake pinned to TLS 1.0 | ClientHello with TLS 1.0 only | Whether the server completes it |
| 4 | Handshake pinned to TLS 1.1 | ClientHello with TLS 1.1 only | Whether the server completes it |
| 5 | Handshake offering only static RSA cipher suites (TLS 1.2 maximum) | ClientHello with `kRSA` suites | Whether the server completes it |

Steps 3 to 5 are skipped with `--no-legacy`; step 2 with `--no-probe`. Steps 3 to 5 return "not checked" when the local TLS library cannot offer the configuration (LibreSSL and hardened OpenSSL builds refuse TLS 1.0).

No application data is sent on any connection. The connections close after the handshake (or after ServerHello for step 2).

### 1.2 The raw ClientHello

Python's `ssl` module cannot offer post-quantum groups unless Python is linked against OpenSSL 3.5 or later, and before Python 3.14 it cannot report which group was negotiated. So the tool builds the ClientHello itself:

- Record layer: handshake, legacy version 0x0301.
- Legacy version 0x0303; 32 random bytes; 32-byte legacy session id (middlebox compatibility).
- Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256; then the TLS 1.2 ECDHE AEAD suites (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8), DHE AEAD suites (0x009E, 0x009F) and static RSA suites (0x009C, 0x009D, 0x002F, 0x0035) so that TLS 1.2-only and RSA-only servers answer rather than abort.
- Extensions: server_name (unless the target is an IP address), supported_groups, ec_point_formats, signature_algorithms, supported_versions (1.3 then 1.2), psk_key_exchange_modes, key_share.
- supported_groups, in order: X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED), X25519 (0x001D), secp256r1 (0x0017), secp384r1 (0x0018).
- key_share entries: one for X25519MLKEM768 (1216 bytes: an ML-KEM-768 encapsulation key of 1184 bytes followed by a 32-byte X25519 public key) and one for X25519 (32 bytes).

The ML-KEM-768 encapsulation key is a placeholder with the exact shape FIPS 203 requires: 768 coefficients each below q = 3329, packed as 12-bit values (ByteEncode12), followed by a 32-byte seed. FIPS 203 requires the server to check the modulus of every coefficient before encapsulating; random bytes would fail that check and the server would abort with illegal_parameter instead of answering. With a well-formed key the server encapsulates and replies with ServerHello, which is all the tool needs. The handshake then fails at the Finished message because the tool holds no matching decapsulation key. Nothing is decrypted at any point.

What is read from the reply:

- ServerHello: the supported_versions extension (TLS 1.3 negotiated or not) and the key_share extension (the selected group). If the 32-byte random equals the HelloRetryRequest constant, the message is a HelloRetryRequest and key_share carries only the group the server wants.
- On TLS 1.2 (no supported_versions, legacy version 0x0303): the tool continues reading handshake messages until ServerKeyExchange, from which it takes the named curve (ECDHE) or the prime length (DHE), or ServerHelloDone without a ServerKeyExchange, which means static RSA key transport.
- An alert record ends the probe and is reported with its description.

Codepoints 0x11EB, 0x11EC and 0x11ED are the hybrid groups from draft-ietf-tls-ecdhe-mlkem as deployed by Chrome, Firefox, Cloudflare, Google and OpenSSL 3.5. The superseded Kyber draft codepoint 0x6399 and the pure ML-KEM codepoints 0x0200 to 0x0202 are recognised if a server selects them but are not offered.

### 1.3 SSH endpoints

One connection:

1. Read lines until one starts with `SSH-` (some servers send a banner first). That is the identification string.
2. Send `SSH-2.0-pqc_scan_0.1\r\n`.
3. Read one binary packet (RFC 4253 section 6) and parse it as SSH_MSG_KEXINIT (section 7.1): ten name-lists in order: key exchange, host key, encryption client-to-server, encryption server-to-client, MAC both ways, compression both ways, languages both ways.
4. Close.

No key exchange is performed and no authentication attempted. The host-key list names the algorithm families the server can sign with; key sizes are not visible in KEXINIT.

### 1.4 Certificate files

PEM or DER, one file or a directory (`.pem`, `.crt`, `.cer`, `.der`, `.cert`). Each certificate is parsed with the `cryptography` library for subject, issuer, public key type and size or curve, signature algorithm, validity dates and subject alternative names.

---

## 2. How observations become findings

The rules live in `pqc_scan/catalog.py` and are exported to `data/algorithm_map.csv`. Each observed algorithm receives:

| Field | Meaning |
|---|---|
| quantum_vulnerable | True when Shor's algorithm on a cryptographically relevant quantum computer breaks it: RSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA, EdDSA. Symmetric ciphers and hashes are not in this class (Grover's algorithm reduces the margin; it does not break them at deployed sizes). |
| hndl | Harvest-now-decrypt-later exposure. Set only on key establishment: traffic recorded today can be opened later if the key exchange is broken. Signatures have no retroactive exposure. |
| classical_status | ok, weak, disallowed or unknown by today's standards, independent of quantum: RSA and DH below 2048 bits, SHA-1 signatures, 3DES, RC4, TLS 1.0 and 1.1, ssh-rsa (SHA-1), group1 and SHA-1 SSH key exchange, CBC ciphers, MD5 and 96-bit MACs. |
| nist_deprecated / nist_disallowed | "after 2030" / "after 2035" for every quantum-vulnerable public-key algorithm, from NIST IR 8547 (final, 27 October 2026). |
| replacement | ML-KEM (FIPS 203) for key establishment, as X25519MLKEM768 in TLS and mlkem768x25519-sha256 in SSH; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, FN-DSA (FIPS 206) in development. |

Per target the findings are summarised into two verdicts and a hygiene list:

- Recorded-traffic exposure (HNDL): YES if the negotiated key exchange is classical, or if a post-quantum exchange was negotiated but a classical fallback is still accepted (static RSA on TLS); NO if a post-quantum group or SSH method was selected; N/A for certificate files; UNKNOWN if the probe could not determine it.
- Signature exposure: YES if the certificate key or any offered host-key algorithm is classical.
- Fix regardless of quantum: every finding with classical status weak or disallowed.

---

## 3. Scoring

The score reproduces the inventory method of the Post-Quantum-Security checklist so that scanned rows and hand-entered rows rank the same way.

```
vulnerability points   Yes 3    classical key exchange
                       Partly 2 post-quantum key exchange but classical signatures, or not determined
                       No 0     both post-quantum (not yet observed in practice)
lifetime band          10 years or more 3; 5 to 9 years 2; under 5 years 1; not given 2
score                  points x band  + 1 if internet-facing  + 1 if vendor-controlled or hard to update
priority               High 7 or more; Medium 4 to 6; Low 1 to 3
```

Lifetime, internet exposure and vendor control come from the targets CSV. When they are missing the row says so in Notes and the unknown band (2) is used; nothing is guessed. The method is a starting assumption of the template, not a regulator's rule. A post-quantum endpoint with classical certificates and long-lived data can still score High under it; the headline line in the output carries the distinction the number cannot.

---

## 4. Limitations

- A server's answer depends on the client it sees. The probe imitates a current browser. A CDN or TLS-terminating proxy answers for the origin behind it; the origin's own configuration is not visible from outside.
- The signature algorithm negotiated in TLS 1.3 is inside the encrypted part of the handshake. The tool infers the authentication algorithm from the certificate's key type, which determines it in practice.
- Only the leaf certificate is inspected on Python before 3.13 (`get_unverified_chain` is newer). Chain validation uses the local trust store, so an internal CA not installed locally shows as untrusted; the scan continues and says so.
- SSH host-key sizes are not in KEXINIT.
- IKE/IPsec, STARTTLS (SMTP, IMAP), DTLS, QUIC, HSMs, KMS, code signing and anything behind authentication are out of scope. They are covered by the checklist's inventory controls, not by this tool.
- Timeouts and firewalls produce "scan failed" rows, never silent omissions.
- Resource estimates for breaking RSA-2048 and the arrival of a cryptographically relevant quantum computer are outside the tool; it reports the NIST schedule, not a prediction.

---

## 5. Reproducing a result by hand

```bash
# TLS: what does OpenSSL 3.5+ negotiate (shows the group on the "Negotiated TLS1.3 group" line)
openssl s_client -connect host:443 -servername host -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null | grep -i "group\|Protocol\|Cipher"

# TLS 1.0 still accepted?
openssl s_client -connect host:443 -tls1 </dev/null

# SSH: the server's KEXINIT lists
ssh -vv -o KexAlgorithms=+curve25519-sha256 host 2>&1 | grep "peer server KEXINIT" -A 6
```

If a hand check disagrees with the tool, the hand check wins; please report the difference.

---

*Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE*
*Educational, not legal advice*
