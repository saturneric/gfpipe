# ProtonMail go-crypto test vectors

From ProtonMail go-crypto <https://github.com/ProtonMail/go-crypto>, commit
`7537b30ff8aaf643512ce8bb78f5f92c44ffa6b4` (2026-09-25). go-crypto is licensed
under the BSD 3-Clause licence; `LICENSE` is its licence file.

`extract.py` regenerates every file here, and `MANIFEST.tsv`, from a checkout:
`python3 -I extract.py <checkout>`. It only reads upstream files. It is not
needed at test time.

## File map

- `json/<name>.key.asc`, `.msg.asc`, `.txt`, from
  `openpgp/integration_tests/testdata/test_vectors.json`, entry `<name>`:
  `privateKey`, `encryptedSignedMessage`, `message`
  (`integration_tests/v2/testdata/` holds the same file)
- `read/<const>.pgp`, `.sig`, from the hex string constant `<const>Hex` (or
  `<const>`) in `openpgp/read_write_test_data.go`, decoded
- `read/<const>.asc`, from the raw-string constant `<const>` in
  `openpgp/read_write_test_data.go` or `openpgp/keys_test_data.go`
- `read/signedInput.txt`, from constant `signedInput`
- `read/issue11503.pgp`, `read/issue11504.pgp`, from the hex strings in
  `TestIssue11503` / `TestIssue11504` (`openpgp/read_test.go`)
- `read/argon2LessMemory.asc`, from the literal in
  `TestSymmetricDecryptionArgon2LessMemory`
- `read/helloWorld.txt`, from `"Hello World :)"`, the data of
  `TestDetachedSignatureExpiredCrossSig`
- `test_data/*`, from `openpgp/test_data/*`, unchanged

## How the expectations were chosen

Each row cites its upstream test in `ref=`. The expectation is what that test
asserts, unless RFC 9580 or gfpipe's documented policy says otherwise. Each
such case has a `note=` in the manifest:

- **`json-*`** (`TestEndToEnd/DecryptPreparedMessage`): upstream decrypts each
  message with its key and requires a valid signature and the given plaintext.
  Here that gives `good:<primary>` and `file:json/<name>.txt` for curve25519,
  curve448rfc9580, p256 and ed25519. The policy changes the others. RSA-1024
  (`rsa`) and DSA/ElGamal (`dsa`) signatures are not good. Brainpool P-256 and
  P-384 are good as upstream; rPGP has no P-512 (`notgood`). The secp256k1 key
  has an ECDH subkey over secp256k1, which rPGP lacks, so gfpack-make refuses
  it (`pack-refused`).
  The p384 and p521 messages are ECDSA signatures over SHA-256. RFC 9580
  5.2.3.2 requires a hash of at least the curve's size (512 bits for
  P-521), so the rows expect `notgood`, although go-crypto accepts them.
- **Signed messages and detached signatures** (`TestSignedMessage`,
  `TestDetachedSignature*`, `TestSignedEncryptedMessage`): good upstream, but
  the keys are RSA-1024 or DSA and the hashes SHA-1, so every row except the
  P-256 one expects `notgood` by policy.
- **Hash and MPI errors** (`TestUnknownHashFunction`,
  `TestMissingHashFunction` (RIPEMD-160), `TestRSASignatureBadMPILength`):
  upstream requires an error, so these rows expect `notgood`.
- **`campbell-quine`** (`TestCampbellQuine`): upstream requires a parse error,
  so the row expects `refused` (exit 2, no output).
- **`recipient-unspecified`** (`TestUnspecifiedRecipient`): a PKESK with the
  wildcard key ID (RFC 9580 5.1). Upstream decrypts it to `Recipient
  unspecified\n`, and so does gpg ("anonymous recipient").
- **`symmetric-compressed`, `v6-decrypt`, `argon2-less-memory`**: decrypt to
  the plaintext the test asserts.
- **`issue11503`, `issue11504`, `corrupted-*`** (`TestIssue1150x`,
  `TestCorruptedMessage*`): upstream requires an error, so these rows expect
  `notdecrypted` (no plaintext released).
- **`expired-cross-sig`** (`TestDetachedSignatureExpiredCrossSig`): the
  signing subkey's embedded primary-key binding signature expired on
  2020-05-07, before the subkey binding and the data signature (both
  2020-08-06). Upstream requires `ErrSignatureExpired`, so the row expects
  `notgood` (RFC 9580 5.2.3.18, 5.2.1.9).
- **`critical-notation`, `v3-signature`**: upstream requires a signature error
  (an unknown critical notation, RFC 9580 5.2.3.24; a v3 signature). These
  rows expect `notgood`. Both keys are RSA-1024 as well.
- **`aead-ocb-openpgpjs`, `message-without-mdc`**: the non-standard AEAD
  packet (tag 20) and SED (tag 9, RFC 9580 5.7) are refused by policy, so both
  rows expect `notdecrypted` (upstream decrypts the first one, and the second
  only with `InsecureAllowUnauthenticatedMessages`).
- **`v5-signed-message`** (`TestReadV5Messages`): the message decrypts with
  the v4 RSA key, but its signer is a v5 key. v5 keys are unsupported, so the
  row expects `notgood`.

## Left out

- `TestReadV5Messages`' v5 certificate (`certv5Test`): a `keys` row would
  expect `pack-refused`, but the runner's `_blobs` cannot parse a v5 key
  (`craft.public_part` raises "key version 5") and the case errors before
  gfpack-make sees it. This is a runner gap.
- `v6PrivKeyInlineSignMsg`: byte-identical to `v6PrivKeyMsg`, and not signed
  (upstream only checks that there is no signature error).
- `test_data/argon2-sym-message.asc` (needs 2 GiB of memory; RFC 9580 A.12 is
  in `../rfc9580`) and `test_data/aead-eax-packet.b64` (a bare packet that
  upstream decrypts with a raw session key). The runner has no session-key
  input.
- The PQC keys (`v6Mldsa*`, `*Mlkem*`, `test_data/pqc`) and the key tests in
  `keys_test.go` that check API results (key selection, expiry, revocation,
  cross-signatures) without any message or signature to verify.
