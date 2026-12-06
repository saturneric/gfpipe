# ProtonMail gopenpgp test vectors

From ProtonMail gopenpgp <https://github.com/ProtonMail/gopenpgp>, commit
`dcc4859aba4cd912c7562a534912fc8fc688e04b` (2026-09-30, v3). gopenpgp is
licensed under the MIT licence; `LICENSE` is its licence file.

`extract.py` regenerates every file here, and `MANIFEST.tsv`, from a checkout:
`python3 -I extract.py <checkout>`. It only reads upstream files. It is not
needed at test time.

## File map

- `testdata/*`, `testdata/signature/*`, from `crypto/testdata/*`, unchanged
- `mime/*`, from `mime/testdata/mime/*`, unchanged
- `interop/unknown_packets.{key,sig}.asc`, from `crypto/interop_test.go`,
  `TestDetachedSignaturesWithUnknownPackets`: `ricarda_key_armor`, `sig`
- `interop/bob.sec.asc`, `interop/signed_encrypted.asc`, from
  `TestSignedAndEncryptedMessages`: `bob_key_armor`, `msg`
- `interop/low_rsa_bits.{key,sig}.asc`, from
  `TestDetachedSignaturesLowRSABits`: `ricarda_key_armor`, `sig`
- `interop/android.{key,sig}.asc`, from `TestDetachedSignaturesAndroid`:
  `ricarda_key_armor`, `sig`
- `interop/android.txt`, from that test's `message`, put through
  `internal.TrimEachLine`, with CRLF line ends: the bytes its `Utf8()`
  verifier hashes
- `expected/message_plaintext`, from `crypto/testdata/message_plaintext` with
  trailing newlines removed, as `readTestFile(..., true)` reads it
- `data/hello_world_bang.txt`, from `testMessage` (`crypto/base_test.go`), the
  data the `signature/*context*` files sign
- `data/hello_world.txt`, from `"hello world"`, signed by
  `signature/detachedSigSignedTwice`
- `data/hello_world_smiley.txt`, from `"Hello World :)"`, from the interop
  tests

## How the expectations were chosen

Each row cites its upstream test in `ref=`. The expectation is what that test
asserts, unless RFC 9580 or gfpipe's policy says otherwise:

- **`sha256-signed`** (`TestSHA256SignedMessageDecryption`): decrypts to the
  plaintext, with a valid signature by the keyring key. **`sha1-signed`**
  (`TestSHA1SignedMessageDecryption`): upstream reports "insecure message hash
  algorithm: SHA-1", and the policy agrees (`notgood`).
- **`signed-unknown-signer`, `mixed-password-public`**
  (`TestSignedMessageDecryption`,
  `TestTextMixedMessageDecryptionWithPassword`): upstream checks only the
  plaintext. Both messages are signed by keys that are not in the testdata, so
  the rows expect `nokey` (exit 2, NO_PUBKEY/ERRSIG), as gpg gives.
- **`issue11`** (`TestIssue11`): decrypts and verifies, with the plaintext
  `message from sender`.
- **`bad-mdc`** (`TestMDCFailDecryption`): upstream decrypts the data packet
  with a raw session key and requires an error. Here the PKESK's own key
  (`sed_key`, Bob) is used, and the row expects `notdecrypted`.
- **`sed-message`**: `testdata/sed_message` (SED, tag 9) is not used by a
  current upstream test. It expects `notdecrypted` (RFC 9580 5.7, policy).
- **`gpg23-aead`** (`TestAEADDecryptionStream`): GnuPG 2.3's AEAD packet (tag
  20). Upstream decrypts it, but the policy refuses it (`notdecrypted`).
- **Context signatures** (`Test_VerifyWith*Context`): signatures carrying a
  `context@proton.ch` notation. Upstream fails the critical ones without a
  verification context (`critical-context`, `double-critical-context`:
  `notgood`, RFC 9580 5.2.3.24). It accepts `non-critical-context` and
  `no-context` (`good`).
- **`signed-twice`**
  (`Test_KeyRing_GetVerifiedSignatureWithTwoKeysTimestampSuccess`): two valid
  signatures, one per key.
- **`interop-unknown-issuer`**, **`interop-signed-encrypted`**
  (`TestDetachedSignaturesWithUnknownPackets`,
  `TestSignedAndEncryptedMessages`): each carries a second signature by a key
  that is not given. Upstream finds the known one valid (`onegood:<fpr>`, exit
  non-zero for the unverifiable one).
- **`interop-low-rsa-bits`** (`TestDetachedSignaturesLowRSABits`): the signing
  subkey is bound by a 512-bit RSA primary. Upstream requires an error, and
  the policy agrees (`notgood`).
- **`interop-android`** (`TestDetachedSignaturesAndroid`): valid.
- **`mime-*`** (`mime/mime_test.go`, scenarios 00, 10, 20): only the outer
  OpenPGP layer is checked. Scenario 00 is signed by the verification key
  (`good`), 10 is unsigned (`decrypt`), and 20 is signed by another key
  (`nokey`).

## Left out

- `sessionkey_*`, `keyring_token`, `TestVerificationReaderEOFBehaviour`,
  `message_badmdc` in its session-key form: the runner has no session-key
  input.
- `message_multipleKeyID`, `message_plainSignature`, `message_expired`: their
  recipients or signers are not in the testdata (upstream only reads key IDs
  from them).
- `key_mismatching_eddsa_key` (secret does not match public), `key_revoked`,
  `key_expiredKey`, `key_futureKey`: upstream checks key properties, with no
  message to decrypt or verify. The runner has no expectation for "this key
  must not be used" other than `pack-refused`, and the policy does not say
  gfpack-make refuses them.
- The MIME inner-layer results (scenarios 01–03, 11–13, 21–23): they are about
  the MIME signature, which gfpipe does not parse.
