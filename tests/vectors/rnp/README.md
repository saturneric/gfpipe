# RNP test vectors

Copied, unchanged, from RNP's test data:

- Repository: <https://github.com/rnpgp/rnp>
- Commit: `db6ec5ae32de2de551dfb512f8c18e4d5eb7603e` (2026-12-04)
- Directory: `src/tests/data`

## Licence

RNP is licensed under the BSD 2-Clause License (Ribose's, plus NetBSD's for
the code that comes from NetPGP). `src/tests/data` carries no licence of its
own. The licence text is copied from the top level as `LICENSE.md`. RNP's
SHAttered PDFs (`test_messages/shattered-{1,2}.pdf`, the published
collision of <https://shattered.io>) are byte for byte the files in
`../sequoia/messages/`, so they are not vendored twice: the rows use
Sequoia's copies.

## File map

Every file keeps its path below `src/tests/data`:

- `test_messages/*`, from `test_messages/*`
- `keyrings/1/{pubring,secring}.gpg`, `info.txt`, from `keyrings/1/` (secret
  keys use the passphrase `password`, as `info.txt` says)
- `test_key_edge_cases/key-rsa-2001-pub.asc`, from the same path
- `test_stream_key_load/ecc-p256-{pub,sec}.asc`, from the same path
  (passphrase `password`)
- `test_key_validity/alice-pub.asc`, from the same path

## How the expectations were chosen

Each row of `MANIFEST.tsv` names the RNP test it follows in its `ref=` flag
(`src/tests/cli_tests.py` or the C++ tests in `src/tests/*.cpp`). The
expectation is what that test asserts, adjusted only where RFC 9580 or
gfpipe's policy says otherwise (noted in the row's `note=`):

- **No MDC** (`enc-no-mdc*`): `cli_tests.py` `test_decryption_unprotected_sed`
  and `ffi.cpp` (#2136). RNP refuses a Symmetrically Encrypted Data packet by
  default and writes nothing. `enc-mdc` is the same message with MDC, and it
  decrypts. Its recipient is an RSA-1024 subkey: RFC 9580 12.4 forbids
  encrypting, signing and verifying with RSA under 2048 bits, not decrypting.
- **AEAD Encrypted Data packet, tag 20** (`enc-aead-*`): `ffi.cpp`. RNP
  decrypts these rfc4880bis messages. gfpipe's policy refuses tag 20, so the
  expectation is `notdecrypted`.
- **PKESK/SKESK of version 10** (`pkesk-skesk-*`): `cli_tests.py`
  `test_pkesk_skesk_wrong_version`. The unknown packets are skipped, and the
  message decrypts with the key or with the password. With only unknown ESKs
  it does not decrypt.
- **SHAttered**: `ffi.cpp` expects every signature to be invalid, even with
  SHA-1 temporarily allowed. That covers the signature over `shattered-1.pdf`,
  the same signature over the colliding `shattered-2.pdf`, the inline-signed
  `shattered-2.pdf.gpg`, and an ECDSA signature forged for an all-zero digest
  (`shattered-forged.pdf.sig`).
- **Expired key and expired subkey** (`signed-expired-*`): `ffi.cpp`. The
  signatures were made before the key or subkey expired, and RNP reports them
  valid. By gfpipe's policy that is `expkeysig`.
- **MD5 and SHA-1 around RNP's cut-off dates** (`signed-md5*`,
  `signed-sha1*`): `ffi.cpp`. RNP accepts MD5 before 2012-01-01 and SHA-1 data
  signatures before 2019-01-19. gfpipe's policy rejects MD5 and SHA-1 data
  signatures at any date (RFC 9580 9.5 forbids MD5 too), so every row is
  `notgood`. The signer of the `keyrings/1` rows is RSA-1024, which is not
  good on its own. `key-rsa-2001-pub.asc` (RSA-2048) makes the MD5
  before/after pair test the hash alone.
- **Critical notation** (`signed-crit-notation`): `ffi-key-sig.cpp`
  `test_ffi_key_critical_notations`. An unknown critical notation makes the
  signature invalid (RFC 9580 5.2.3.7 and 5.2.3.24).
- **One-pass edge cases** (`onepass-*`, `*-sig-v10-*`, `*-sig-v11-*`):
  `cli_tests.py` `test_onepass_edge_cases`:
  - One-pass packet naming another key ID: good.
  - Unknown one-pass hash, or a one-pass hash that differs from the
    signature's: not good.
  - Two one-passes and two signatures: both good.
  - Two signatures, one of an unknown version (inline, detached and
    cleartext): exactly one good, exit not 0 (RNP exits 1; RFC 9580 5.2.5 says
    to ignore the unknown signature and never report it good).
  - One change from RNP: `onepass-extra-without-signature` (two one-pass
    packets, one signature). RNP accepts it with a warning. The RFC 9580 10.3
    grammar makes it no OpenPGP message, and `tests/cases/sq_vectors.py`
    (`two-one-pass-one-signature`) already expects it to be rejected, so the
    row expects `notgood`.

## Left out

- `message.txt.signed-2-2-onepass-v10` (not vendored: a one-pass packet of
  unknown version ahead of a good one, then two signatures): RNP reports one
  good signature and exits 0. RFC 9580 10.3.2.2 says such a version mismatch
  invalidates that one signature. None of the runner's expectations means "one
  good signature, any exit code".
- Everything else in `src/tests/data` (about 11 MB) is out of scope: key store
  formats (G10, KBX), fuzzing corpora, PQC drafts and CLI behaviour.
