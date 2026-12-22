# OpenPGP interoperability test cases (End-to-End)

The declarative test cases of the OpenPGP interoperability project started by
Google's End-to-End team (originally
<https://github.com/google/openpgp-interop>), as rPGP carries them in
`tests/openpgp-interop`. Keys and messages made by GnuPG 1.4 to 2.1, PGP 6.5
and 10.0, End-to-End, OpenKeychain and others. `tests/cases/vectors.py` runs
`MANIFEST.tsv` (format: `tests/gfptest/vectors.py`).

- **Source:** rPGP, <https://github.com/saturneric/rpgp> (GpgFrontend's fork
  of <https://github.com/rpgp/rpgp>), `tests/openpgp-interop/`, read from a
  local checkout.
- **Commit:** `7cd74a6af8c5caa3bc72f8db480bcf5a4d1af938`.
- **Licence:** Apache-2.0, "Copyright 2015 The OpenPGP Interoperability
  Project Authors" (`LICENSE`, copied from the suite).

## Regenerating

    python3 -I extract.py PATH/TO/RPGP

copies the files and rewrites `MANIFEST.tsv`; it is not used at test time. Do
not edit the manifest by hand.

## File map

- `keys/*.asc`, `keys/*.json` (11 import cases), from
  `tests/openpgp-interop/testcases/keys/`
- `messages/*.asc`, `messages/*.json` (39 decrypt cases with their keys), from
  `tests/openpgp-interop/testcases/messages/`
- `LICENSE`, from `tests/openpgp-interop/LICENSE`
- `../rpgp/bob.sec.asc` (not copied again), from
  `tests/draft-bre-openpgp-samples-00/bob.sec.asc`, the camellia cases'
  `decryptKey`

The JSON files stay as the record of what each case expects.

## How the expectations were chosen

`extract.py` maps each JSON file mechanically (its docstring has the details):

- **`"type": "import"`** - the suite's README: the key must be read and
  validated. Every import case is a valid key, so `keys` / `pack-ok`. The
  suite's further checks (`expected_uids`, `expected_fingerprint`,
  `expected_subkeys`: revoked subkeys and unsigned or badly signed user IDs
  dropped) cannot be expressed: the `keys` op only sees "packaged or refused".
- **`"type": "decrypt"`** - decrypt with `decryptKey` and `passphrase`; the
  output must be `textcontent`. With a `verifyKey`, the message must also be
  signed by it: `good:<fingerprint of verifyKey's primary>`, computed from the
  key packet. gfpipe's policy turns that into `notgood` for a DSA, RSA under
  2048 bits or Brainpool P-512 ECDSA signer, or an MD5/SHA-1/RIPEMD-160
  data signature (no case left in the manifest hits it; the hashes, inside the
  encrypted data, were read with `gpg --list-packets`: SHA-256 or SHA-512).
  `filename` and `timestamp` are not checked (the runner has no way to).

rPGP runs the same cases in `tests/message_test.rs` (`msg_test!`) and
`tests/key_test.rs`. It skips `gnupg-v1-002` (ElGamal: rPGP has no ElGamal
decryption), `e2e-001/002`, `openkeychain-001` (commented out as ECDH) and
`gnupg-v2-1-5-00*` (commented out as parse errors in old rPGP); here they keep
the suite's expectation, so a failure among them is a gap, not a manifest
error. Every message is SEIPD v1 (gpg reports MDC for all), with IDEA, 3DES,
CAST5, Blowfish, AES, Twofish or Camellia; RFC 9580 lets an implementation
decrypt the old ciphers, and gfpipe's policy does not refuse them.

## Left out

`extract.py` leaves out cases with a key whose primary is RSA Encrypt-Only
or Sign-Only (algorithm 2 or 3) and lists them as comments at the end of
`MANIFEST.tsv`: `key-subkey-001-import`, `msg-gnupg-v1-001`,
`msg-gnupg-v1-003`. When they were imported, the vectors runner could not
fingerprint keys with those algorithm IDs. Both messages are signed by an
RSA-1024 key, so by policy they would be `notgood` rows anyway.
