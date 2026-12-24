<!-- SPDX-FileCopyrightText: Copyright 2026
SPDX-License-Identifier: Apache-2.0 -->

# FFDH keys are plain integers, not `cryptography` objects

`cryptography` 50.0.0 deprecated everything finite-field Diffie-Hellman: the
`asymmetric.dh` types and loading FFDH keys through the key loading APIs ("support
will be removed in a future release"). No removal release is named. pycryptodome
has no FFDH key class (`Crypto.Protocol.DH` takes elliptic-curve keys only).
Pinning `cryptography` below the removal was rejected: it only postpones the break.

## What

`keyutils_py.keys.trad_keys.DHPrivateKey` and `DHPublicKey` hold the integers
`p`, `g`, the optional subgroup order `q`, `x` and `y = g^x mod p`. SubjectPublicKeyInfo
and PKCS #8 are coded with pyasn1, as PEM or DER, plain or encrypted (the PBES2 helpers of
`key_pyasn1_utils`). Both OIDs are read: `dhpublicnumber` (RFC 3279 Section 2.3.3,
`DomainParameters` with `q`) and PKCS #3 `dhKeyAgreement` (`DHParameter`). `dhpublicnumber` is
written when `q` is known, `dhKeyAgreement` otherwise, which is what OpenSSL 3.5 writes
for DHX and DH keys; re-encoding OpenSSL's files is byte-identical. The serialisation
methods take `cryptography`'s `Encoding`, `PrivateFormat`, `PublicFormat` and encryption
enums, which are not deprecated, so call shapes stay the same. Ruff rule TID251 bans
imports of `cryptography.hazmat.primitives.asymmetric.dh` and of its Rust binding
`cryptography.hazmat.bindings._rust.openssl.dh`.

## Checked

`p` has at most 8192 bits (before any arithmetic) and is odd, `1 < g < p - 1`, `q` divides
`p - 1` with `1 < q <= (p - 1) / 2` (`p = jq + 1` with `j >= 2`, RFC 2631 Sections 2.2 and
2.2.2), `g^q mod p = 1` when `q` is known (`g` has order `q`), `1 < y < p - 1`,
`0 < x < p - 1`, `x < q` when `q` is known, `y = g^x mod p` when a private key also carries
`y`, and `y^q mod p = 1` when `q` is known (RFC 2631 Section 2.1.5). Malformed input, input
that is not `bytes`, trailing bytes, missing parameters and a wrong password raise
`InvalidKeyData` from the classes' `load` (the file loader `load_private_key_from_file` raises
`ValueError` for a wrong password, as for every key it decrypts). A PEM block must be the only block: its BEGIN and END lines must carry the
label of the kind of key (`PUBLIC KEY`, `PRIVATE KEY`, and `ENCRYPTED PRIVATE KEY` when a
password is given), and nothing may stand before, between or after them, and the body must be
strict base64. A password with an unencrypted PEM file is therefore a label error, as is an
encrypted PEM file without one.

The subgroup check holds only against a trusted `q`: a key read from untrusted data carries
its own `q`, and a forged one such as `(p - 1) / 2` passes it. `q` therefore takes part in
equality and hashing, and key-agreement code must compare `(p, g, q)` with its own domain
parameters before it uses a peer's `y`.

## Not checked

Primality of `p` and `q`, a minimum size of `p`, and the `j`, `validationParms` and
`privateValueLength` fields (read and ignored). Non-minimal (BER) encodings are accepted, as
by every loader in this package.

Loading costs CPU: an 8192-bit key needs two (public) or three (private) modular
exponentiations with an exponent of that size, measured at about 2 s and 3 s, so callers must
rate-limit untrusted input.

## Generation

Without `p`, the key uses the RFC 7919 group of the requested size (`g = 2`,
`q = (p - 1) / 2`) and draws `x` with `secrets`, over the full range `1 <= x <= q - 1`
(RFC 7919 Section 5.2 allows shorter exponents). No safe prime is generated.

An explicit `p` must have at least 512 bits (`ValueError`, as `cryptography` demanded) and, like
a loaded `p`, is not tested for primality: `cryptography` rejected a composite `p`, this code
does not.

With explicit `p` and `g`, `q` is unknown: `x` is drawn from `2 <= x <= p - 2` and the key
is written as `dhKeyAgreement`. If `p` and `g` belong to an X9.42 group that OpenSSL knows,
`openssl pkey -check` can reject such a key because `x >= q`; pass `secret_scalar` to
choose `x`.

## Limits

Python `pow` is not constant time: the keys are for testing and interoperability.
There is no `exchange()`, because nothing in the package calls it on a DH key. If it is
added, the peer value must be validated first (NIST SP 800-56A Rev. 3 Section 5.6.2.3.1).
