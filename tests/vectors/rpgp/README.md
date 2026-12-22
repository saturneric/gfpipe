# rPGP test vectors

Test data from rPGP's own test suite:

- Repository: <https://github.com/saturneric/rpgp>, GpgFrontend's fork of
  <https://github.com/rpgp/rpgp> (upstream main `e333c03` plus one commit)
- Commit: `7cd74a6af8c5caa3bc72f8db480bcf5a4d1af938`, the revision
  GpgFrontend's `rust/Cargo.toml` pins
- Licence: MIT or Apache-2.0; `LICENSE-MIT` is rPGP's MIT licence. The
  four `openpgp/samplekeys/ecc-sample-*` files are GnuPG's
  (GPL-3.0-or-later, like gfpipe), which rPGP copied from GnuPG's
  `tests/openpgp`.

Some of these reproduce attacks first published elsewhere: `bob.sec.asc`
is the sample key of draft-bre-openpgp-samples, the `gpg.fail` vectors
reproduce the findings published at gpg.fail, and the message-structure
vectors follow the OpenPGP interoperability test suite. rPGP distributes
them under its own licence.

Two kinds of cases use these files:

- `tests/cases/sq_vectors.py` (cases `sq/...`): hand-written cases for
  the message-structure attacks, using the files at the top of the file
  map below.
- `MANIFEST.tsv` (cases `vectors/rpgp/...`, format in
  `tests/gfptest/vectors.py`): one case per row, run by
  `tests/cases/vectors.py`.

The files were copied by hand from a local checkout; there is no
`extract.py`.


## File map

Each file keeps its path below rPGP's `tests/` directory (`X` here is
`tests/X` upstream), except the first group.

For the hand-written cases:

- `bob.sec.asc`, from `tests/draft-bre-openpgp-samples-00/bob.sec.asc`
  (byte for byte also `tests/unit-tests/cleartext-key-01.asc`)
- `gpg.fail-notdash.asc`, from `tests/unit-tests/csf/gpg.fail-notdash`
- `literal_eating_mdc.asc`, `multi_message_1.asc`, `two_messages.asc`,
  `partial_invalid_{short_last,two_fixed,two_fixed_empty}.asc`,
  `two_literals_first_compressed{,_two_times}.asc`, `quine.out`, from
  `tests/`
- `polyglot.armor`, from `tests/unit-tests/polyglot.armor`

For the manifest:

- `rfc9580/README` and every file of `rfc9580/{v4-ed25519-x25519,
  v4-legacy,v4-nistp,v4-rsa,v6-25519-annex-a-4,v6-ed25519-x448,
  v6-ed448-x448,v6-nistp,v6-rsa}/`, plus
  `rfc9580/v6-legacy_illegal/tsk.asc`
- `pqc/v*-sample-*.asc` (25 files, all of `tests/pqc/`)
- `locked-tsk-go.asc`, `locked-tsk-sq.asc`
- `s2k/legacy_cfb_aes256.asc`, `s2k/malleable_cfb.asc`
- `weird/*.asc`, `weird/*.sig`
- `openpgp/samplekeys/ecc-sample-{1,2,3,4}-{pub,sec}.asc`
- `ecdh/brainpool/{public,locked-sec,unlocked-sec}.asc`,
  `ecdh/unknown_oid{,_malformed}_sec.asc`
- `ecdsa/bp256.{pub,sec}`, `eddsa/bp256.{pub,sec}`
- `adsk.{pub,sec}.asc`, `carol.{pub,sec}.asc`, `rsa8k/rsa8k.{pub,sec}.asc`
- `unit-tests/hsm/{alice-rsa4096.priv,msg-to-alice4096.enc,
  bob-curve25519.priv,msg-to-bob25519.enc}`
- `wildcard.msg`, `sym-password.msg`, `binary_password.pgp`,
  `message_other_hash.asc`, `message_other_pub_algo.asc`,
  `message_future_signature.asc`, `two_signed.asc`
- `sigs/unknown_hash.sig.asc`, `sigs/unknown_one_pass.sig.asc`
- `gnupg/msg_to_bob.asc`, `gnupg/msg_to_bob_multi_chunk.asc`
- `unit-tests/csf/{alice.pub.asc,msg.csf,empty.csf,
  starts-with-newline.csf}`
- `unit-tests/cleartext-msg-01.asc`,
  `unit-tests/cleartext-msg-0{1,2}-fail.asc`
- `unit-tests/csf-puppet/{DEB-GPG-KEY-puppet-20250406,InRelease}`
- `unit-tests/text_signature_normalization{_alice.key,.msg}`
- `malformed/non-canonical-mpi-backsig.pub.asc`
- `fuzz/*` (4 files), `mock_pq/*` (4 files)

Not files upstream:

- `extracted/csf-openpgpjs-mixed-line-endings.asc`: the `MSG` string of
  `test_csf_openpgp_js_mixed_line_endings` in `src/composed/cleartext.rs`,
  unescaped
- `extracted/short-x25519-pkesk-seipdv2.pgp`: the `MSG_HEX` string of
  `short_x25519_pkesk` in `tests/message_test.rs`, hex-decoded
- `weird/test.data` (`test`), `pqc/testing.txt` (`Testing\n`),
  `pqc/xxx.txt` (`XXX`): the data the upstream tests sign or verify over
  (`DATA` in `key_test.rs`, the literal strings in `pqc.rs`)


## How the manifest's expectations were chosen

Each expectation is what the upstream test asserts, or RFC 9580 where the
test asserts less, changed only for gfpipe's documented policy. By group:

- `rfc9580/`, from `tests/rfc9580.rs`: `rfc9580_decrypt_seipdv1_msg` and
  `rfc9580_decrypt_seipdv2_msg` decrypt every `enc-*.msg` to
  `hello world\n` (see `rfc9580/README`); `rfc9580_verify_csf` verifies
  every `csf.msg` with the case's key (good, by its primary).
  `rfc9580_legacy_25519_illegal_in_v6` asserts that the v6 key with legacy
  25519 OIDs fails to load (RFC 9580 9.2: MUST NOT accept), so
  `pack-refused`. `short-x25519-pkesk-not-decrypted` is `message_test.rs`
  `short_x25519_pkesk` (GHSA-939f-rrrj-p2pc): it must not decrypt.
- `pqc/`, from `tests/pqc.rs`: `test_a_*_1/2` load each secret and public
  key (`pack-ok`); `test_a_*_3` (and `test_a_2_4`) decrypt each message to
  `Testing\n` and verify its signature by the sample key (good);
  `test_a_*_4`, `test_a_6_3` and `test_a_7_3` verify each detached
  signature over `Testing\n` (good) and assert it fails over `XXX` (bad).
  GpgFrontend builds rPGP with its `pqc` feature, so nothing is changed.
- Locked keys, from `key_test.rs` `test_locked_v6_go`,
  `test_locked_v6_sq`, `test_unlock_legacycfb_aes256` and
  `test_unlock_malleablecfb`: they load and unlock with `password`
  (`pack-ok`; the passphrase column records it, the `keys` operation does
  not use it).
- `weird/`, from `test_short_ed25519` and `test_non_standard_rsa_modulus`:
  the GnuPG-made detached signature over `test` verifies (good; Ed25519 and
  RSA-2048 with SHA-512, both allowed by policy).
- ECC samples, from the `openpgp_key!` entries of `key_test.rs` and
  `private_ecc{1,2,3}_verify`: the P-256, P-384 and P-521 keys parse
  (`pack-ok`; `-2-sec` and `-3-sec` have no self-signatures, which
  `pack-ok` does not examine). `ecc-sample-4` is ECDSA over secp256k1,
  which rPGP supports (only ECDH over secp256k1 is refused): `pack-ok`.
- Brainpool and unknown curves, from `test_ecdh_unknown_brainpool_*`,
  `test_unknown_ecdh_curve_oid`, `test_bp_ecdsa_*` and `test_bp_eddsa_*`:
  the keys parse (`pack-ok`; no Brainpool key is refused outright, though
  P-512 cannot be used).
  `test_unknown_ecdh_curve_malformed_oid` asserts an error
  (`pack-refused`).
- adsk, carol, rsa8k, from `load_adsk_pub/_sec`, `carol.rs` and
  `large_rsa.rs`: the keys load (`pack-ok`; rsa8k only in the full tier).
- hsm, from `hsm-test.rs` `card_decrypt`: both messages decrypt to
  `foo bar` (upstream through a fake card; here with the software keys,
  which hold the same secrets).
- Messages, from `message_test.rs`: `wildcard_id_decrypt`
  (`Hello World :)`), `skesk_decrypt` (`hello world`, passphrase
  `password`), `binary_msg_password` (passphrase `1234`; the SHA-256 is of
  gpg's plaintext, rPGP only checks the file name).
  `test_signature_leniency`, `test_unknown_hash` and
  `test_unknown_one_pass`: the messages must decrypt; a signature with hash
  99 or public-key algorithm 99 cannot be good (`notgood`), and in the
  messages with a v23 one-pass signature and signature beside Bob's v4
  one, the unknown version must be ignored and Bob's signature is good
  (RFC 9580 5.2.5). `test_two_signed_messages`: two concatenated signed
  messages are an error (`notgood`). `tests/gnupg.rs` reads GnuPG's OCB
  packet, which gfpipe's policy refuses (`notdecrypted`).
- Cleartext, from `any_test.rs` `load_csf*` and
  `src/composed/cleartext.rs`: `msg.csf`, `empty.csf`,
  `starts-with-newline.csf` (signed text `\ntest\n`),
  `cleartext-msg-01.asc` and the OpenPGP.js message with mixed line
  endings are good. `test_cleartext_interop_testsuite_1_fail` asserts that
  text after the END line is an error (`notgood`).
  `test_cleartext_interop_testsuite_2_fail` asserts the same for text
  before the BEGIN line, and that row expects it too (`notgood`): RFC 9580
  7.1 starts the message at its header line, and text before it could be
  taken as signed (gpg accepts it).
  `test_verify_csf_puppet` verifies `InRelease`: the signature dates from
  2024-10-22 and the key expired on 2025-04-06, so by policy it is
  `expkeysig`. `test_text_signature_normalization`: a type 0x01 signature
  over binary literal data `foo\nbar\r\nbaz` is good (RFC 9580 5.2.1.2),
  and the output is the literal data unchanged.
- Malformed, fuzz and mock PQ: `test_non_canonical_mpi_in_backsig`
  (default features, as GpgFrontend builds rPGP) asserts the certificate
  is refused. `fuzz_msg_reader` only asserts no crash; the inputs hold SED
  and no valid signature, so `notgood` or `notdecrypted`.
  `fuzz_msg_reader_fail` asserts a parse error (`refused`: exit 2, no
  output). `test_mock_pq_cert_leniency_unknown_algo_mpi` parses
  (`pack-ok`), and Bob's primary in it still verifies Bob's cleartext
  message; `test_mock_pq_cert_leniency_{ecdsa,eddsa,ecdh}_opaque` skip
  the subkey they cannot read and keep the certificate (`pack-ok`).


## Left out

- `tests/pgp6/` (`hello.msg`, SED to a v3 RSA key; `alice.sec.asc` and
  `expiring.pgp`, both v3 keys): gfpipe has no v3 keys, and without
  Alice's key the SED row would pass for the wrong reason. SED refusal is
  covered by `../gpgfrontend` (`enc-sed-tag9`).
- `rfc9580/v6-legacy_illegal/{csf,enc-seipdv2}.msg`: rows using them fail
  at packaging when gfpack-make rightly refuses the key, and the runner
  has no "refused at packaging or not good" expectation. The key row
  covers it.
- Round trips (`rfc9580_*_roundtrip*`, `test_rsa_8192`,
  `test_ml_kem_1024_x448`, `card_sign`, the many-signatures tests): the
  runner has no encrypt or sign operation. The locked keys are only
  packaged; no message is encrypted to them.
- Key details the upstream tests assert (fingerprints, flags, ADSK key
  flags, serialisation round trips, unbound user IDs): the `keys`
  operation only sees "packaged or refused".
- Covered by other sources: `tests/openpgp/` (GnuPG's data, see
  `../gnupg`) and `tests/openpgp-interop` (see `../openpgp-interop`).
- Not taken: `autocrypt/`, `openpgpjs/`, `bad_ecdh/`,
  `unit-tests/{aead,argon2,padding,partial-body-length}`,
  `perturbed.pub.asc`, `key_pub_regression1.asc`, `evn.cert`, and the
  Rust-only tests (`seipdv1.rs`, `security.rs`, `forwarding.rs`, ...).
