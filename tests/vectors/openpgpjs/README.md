# openpgp.js test vectors

From openpgp.js <https://github.com/openpgpjs/openpgpjs>, commit
`ea041b3c70ebc680f955127cfbc1f922a9f3fd0a` (2026-11-20). openpgp.js is
licensed under the GNU LGPL, version 3 or later (LGPL-3.0-or-later); `LICENSE`
is its licence file.

The keys, messages and signatures are string literals in the test sources.
`extract.py` reads those sources as text, extracts the literals with a small
tokenizer and writes every file here, and `MANIFEST.tsv`: `python3 -I
extract.py <checkout>`. Nothing upstream is built or run. It is not needed at
test time.

## File map

`T(title)` is the test `it('title', ...)`. A name is the variable that holds
the literal.

- `signature/sequoia_bob.pub.asc`, from `test/general/signature.js`,
  `sequoiaBobPublicKey`
- `signature/marker.sig.asc`, from signature.js, T(Ignores marker packets when
  verifying signatures) `signatureWithMarkerPacket`
- `signature/key_expired_binding.asc`, `expired_binding.sig.asc`, from
  `keyExpiredBindingSig`; T(Verification fails if primary key binding
  signature is expired) `armoredSignature`
- `signature/reformatted.{key,msg}.asc`, from T(Verification fails if signing
  key's self-sig were created after the time of signing, ...)
  `armoredReformattedKey`, `armoredMessage`
- `signature/v6_salt.{msg,key}.asc`, from T(Verification fails if v6 signature
  has unexpected salt length)
- `signature/spoof_header_{text,vtab}.asc`, from T(Reject cleartext message
  with arbitrary text added around hash headers (spoofed cleartext message)),
  first and second literal
- `signature/pub_key_arm2.asc`, `sha1_rsa1024.asc`, from `pub_key_arm2`;
  T(Verify V4 signature. Hash: SHA1. PK: RSA. ...) `signedArmor`
- `signature/v6_one_pass{,.key}.asc`, from T(Verify signed message with a v6
  one pass signature)
- `signature/two_ops{,.v6,.v4}.asc`, from T(Verify signed message with two one
  pass signatures (v3 and v6))
- `signature/v6_cleartext{,.key}.asc`, from T(Verify v6 cleartext signed
  message with openpgp.verify)
- `signature/latin1.{sig,key}.asc`, `data/latin1.bin`, from T(Verify latin-1
  signed message), `pub_latin1_msg`, the bytes `48e46c6cf62057e86c74`
- `signature/trailing_spaces_gpg.asc`, from T(Verify cleartext signed message
  with trailing spaces from GPG)
- `signature/missing_trailing_sig.asc`, from T(Verify signed message with
  missing signature packet)
- `signature/unknown_version{.sig,.key,_cleartext}.asc`, from T(Should verify
  detached / cleartext signature with some unknown versions of Signature
  packets)
- `signature/short_{rsa,eddsa}.{key,msg}.asc`, from T(should verify a shorter
  RSA / EdDSA signature)
- `security/other.pub.asc`, `bypass_original.asc`, from
  `test/security/message_signature_bypass.js`: `OTHERPUBKEY`, `ORIGINAL`
- `security/bypass_fake.asc`, from the same test's forgery, rebuilt from its
  recipe: `ORIGINAL` with "You owe me" changed to "I owe you", and its
  signature replaced by `STANDALONE_PKT`
- `security/pref_algo.{msg,key}.asc`, from
  `test/security/preferred_algo_mismatch.js`
- `openpgp/pkcs1.key.asc`, `pkcs1_pad{02,000002}.asc`, from
  `test/general/openpgp.js`: `rsaPrivateKeyPKCS1`; T(RSA decryption with PKCS1
  padding of wrong length should fail)
- `openpgp/two_password_gpg_fail.asc`, `data/korean.txt`, from
  `twoPasswordGPGFail`, `password2`; the plaintext that test asserts
- `openpgp/three_passwords.pgp`, from T(should decrypt with three passwords),
  the hex message
- `openpgp/blowfish.asc`, from T(should decrypt Blowfish message)
- `openpgp/skesk_literal.asc`, from T(should fail to decrypt a message
  containing a literal packet (and a session key))
- `openpgp/sed.{key,msg}.asc`, from T(should fail to decrypt
  non-integrity-protected message by default)
- `openpgp/x25519_v4.{key,msg}.asc`, from T(supports decrypting new x25519
  format (v4 key))
- `openpgp/legacy_aead_gcm.asc`, from T(supports decrypting a legacy AEAD
  message encrypted by OpenPGP.js v5 with `experimentalGCM` ...)
- `derived/*.modified.pgp`, from `two_password_gpg_fail` and `x25519_v4` with
  one bit of the SEIPD ciphertext flipped (see below)
- `data/*.txt`, from the plain texts the tests sign: `Marker + Detached
  signature`, `Hello World :)`, `hello world`

## How the expectations were chosen

Each row cites its upstream test in `ref=`. The expectation is what that test
asserts, unless RFC 9580 or gfpipe's policy says otherwise:

- **Valid signatures** (`marker-packet`, `v6-one-pass`, `two-one-pass-v3-v6`,
  `v6-cleartext`, `unknown-version-*`, `shorter-eddsa-signature`): the test
  requires each signature to verify, so these rows expect `good:<fprs>`. For
  `unknown-version-*`, the v23 Signature packet beside the v4 one must be
  ignored: the test asserts exactly one signature (RFC 9580 5.2.5, 10.3.2.2:
  "a signature with an unknown version SHOULD be discarded").
- **`latin1-text-signature`**: valid upstream. The signature dates from 2020,
  and the key expired in January 2025, so the policy gives `expkeysig`.
- **`expired-backsig`**: the signing subkey's primary-key binding signature
  (0x19) had expired when it signed. Upstream rejects it as expired, so the
  row expects `notgood` (RFC 9580 5.2.3.18).
- **`selfsig-after-signature`**: the key was reformatted, so all its
  self-signatures postdate the message signature. openpgp.js rejects this by
  default (`allowInsecureVerificationWithReformattedKeys` off), but RFC
  9580 has no such rule and gpg accepts it, so the row expects good.
- **`v6-salt-length`**: a v6 signature whose salt is shorter than SHA-256
  requires. Upstream rejects it, and so must RFC 9580 5.2.3 ("MUST match"):
  `notgood`.
- **`cleartext-spoof-header-*`** (CVE-2023-41037): text placed around the
  `Hash:` header, or after it behind a vertical tab. Upstream refuses to parse
  them. The signer's key is not in the tests, so the rows run without keys and
  expect `notgood`.
- **`standalone-signature-bypass`** (`message_signature_bypass.js`,
  CVE-2019-9153): the text of a signed cleartext message is changed and its
  signature replaced by a standalone signature (0x02) from the same key.
  Upstream returns no signatures, so the row expects `notgood`. The unmodified
  template (`-control`) is a positive control (`good`) that upstream does not
  assert.
- **Policy rows** (`sha1-rsa1024`, `trailing-spaces-gpg-sha1`: SHA-1 and
  RSA-1024; `missing-trailing-signature`: a one-pass signature without its
  Signature packet, which upstream does not verify, also RSA-1024): `notgood`.
- **`shorter-rsa-signature-aead`**, **`legacy-aead-gcm`**: messages in the
  non-standard AEAD packet (tag 20), refused by policy: `notdecrypted`
  (upstream decrypts them).
- **`preferred-algo-mismatch`**: upstream rejects it ("A non-preferred
  symmetric algorithm was used"). The message's session key is Blowfish, and
  its integrity check fails as well (gpg: "encrypted message has been
  manipulated"), so the row expects `notdecrypted`.
- **`pkcs1-padding-02`, `pkcs1-padding-000002`**: PKCS#1 v1.5 paddings of the
  wrong length. Upstream fails both: `notdecrypted`.
- **`two-passwords-gpg-fails`, `three-passwords`, `blowfish`, `x25519-v4`**:
  decrypt to the plaintext the test asserts. The first message's literal
  packet is text (`u`) with CRLF line ends. Upstream returns `short
  message\nnext line\n한국어/조선말` (gpg also writes LF), and the row expects those
  bytes.
- **`skesk-then-literal`**: an SKESK followed by a plain Literal packet.
  Upstream fails it ("No encrypted data found"), and it breaks the message
  grammar of RFC 9580 10.3: `notdecrypted`.
- **`sed-by-default`**: SED (tag 9) fails by default upstream, and the policy
  refuses it: `notdecrypted`.
- **`modified-seipd-*`** (the "unauthenticated stream" cases of
  `test/general/streaming.js`, `Detect modification
  (allowUnauthenticatedStream=true)` and `Detect modification when not passing
  public keys`): upstream makes fresh messages at run time and corrupts one
  character of their ciphertext. It then requires "Modification detected" even
  when unauthenticated streaming is allowed. These rows apply the same
  corruption to two of the static messages here: one bit flipped in the middle
  of the SEIPD (v1, MDC) ciphertext (`flip_seipd` in extract.py). They expect
  `notdecrypted`: no plaintext may be released.

## Left out

- Vectors that need a v5 key (T(should verify a shorter ECDSA signature)): the
  runner's `_blobs` cannot parse v5 keys (`craft.public_part` raises), so even
  a `pack-refused` row errors. This is a runner gap.
- `test/security/subkey_trust.js` and the "expired at the time of signing"
  tests: their keys and messages are made at run time (`generateKey`,
  `reformatKey`). `test/general/packet.js` grammar tests: made at run time and
  decrypted with a raw session key, which the runner cannot pass.
- `test/security/unsigned_subpackets.js` (the key must not become usable for
  encryption) and T(Should parse a signature with a critical unknown
  subpacket, but not verify it): both are about key usability. The runner has
  no encrypt operation, nor an expectation "this key is unusable".
- Messages signed by both `pub_key_arm2` (RSA-1024) and `pub_key_arm3`
  (expired in 2018): one signature is EXPKEYSIG and the other not good, which
  no expectation describes.
- T(should decrypt broken ECC message from old OpenPGP.js / old go crypto):
  workarounds for non-conforming encoders, with no RFC basis for the expected
  result.
- The many vectors that repeat `../rfc9580` (RFC 9580 Appendix A) or only
  exercise key generation and API options.
