# GnuPG test vectors

GnuPG's own test data, from `tests/openpgp` of a GnuPG checkout:

- Repository: <https://dev.gnupg.org/source/gnupg.git>
- Commit: `bc7c91bee521e4adf3506ca32bf34177b84ce1c5`
  (`gnupg-2.5.18-21-gbc7c91bee`)
- Licence: GNU General Public License, version 3 or later
  (GPL-3.0-or-later), like gfpipe.

Two kinds of cases use these files:

- `tests/cases/gnupg_vectors.py` (cases `gnupg/...`): hand-written cases
  for GnuPG's message-structure attacks, armor edge cases and legacy
  signatures. GnuPG's "valid" signed messages are DSA with SHA-1, made
  between 2001 and 2006. RFC 9580 forbids accepting those (sections 9.5
  and 12.5), so gfpipe must not call them good.
- `MANIFEST.tsv` (cases `vectors/gnupg/...`, format in
  `tests/gfptest/vectors.py`): one case per row, run by
  `tests/cases/vectors.py`.

`extract.py GNUPG_SOURCE_DIR` regenerates every file here; building
`derived/` needs `gpg` on PATH.


## File map

Copied byte for byte, from `tests/openpgp/` to the same path here:

- `pubdemo.asc`, `secdemo.asc`, `secring.asc`
- `plain-1.asc`, `plain-2.asc`, `plain-3.asc`, `plain-large.asc`,
  `plain-1-pgp.asc`
- `bug537-test.data.asc`, `bug894-test.asc`, `bug1223-good.asc`
- `forged-keyring.gpg`
- `key-selection/0.asc` to `4.asc`
- `samplekeys/*` (24 files)
- `samplemsgs/*` (55 files)

Scheme strings: each `(define NAME "...")` holding an armored block is
written as `SCRIPT/NAME.asc`, where SCRIPT is the script's name without
`.scm`:

- `signed-messages/*`: every string of `signed-messages.scm`
- `multisig/*`: every string of `multisig.scm`
- `armor/armored_key_8192.asc`, `armor/nopad_armored_msg.asc`,
  `armor/alpha_seckey.asc`: from `armor.scm`
- `gpgv-forged-keyring/msg_signed_asc.asc`: from `gpgv-forged-keyring.scm`
- `ecc/*`: every string of `ecc.scm`
- `issue5120/*`: every string of `issue5120.scm`

Derived files, not in GnuPG, which `extract.py` makes from the files
named. gpg 2.4.7 accepts every derived key, and decrypts or verifies with
it what GnuPG's tests expect.

- `derived/ecc-sample-{2,3}-sec-merged.asc`: from
  `samplekeys/ecc-sample-{2,3}-sec.asc` and `-pub.asc`. PGP made these
  secret keys without self-signatures (see `samplekeys/README`), and
  `ecc.scm` imports them with `--allow-non-selfsigned-uid` after the
  public keys. These are the secret packets, unchanged, with the public
  key's user ID and subkey binding signatures added, as gpg's import
  merges them.
- `derived/pgp5-sec-merged.asc`: the same for PGP 5's rings,
  `secring.skr.asc` (no signatures) and `pubring.pkr.asc`, trust packets
  dropped.
- `derived/alpha-sec-revoked.asc`: Alpha, the first key of `secdemo.asc`,
  with `samplemsgs/revoke-2D727CC768697734.asc` placed after its primary
  key, as `import-revocation-certificate.scm` imports it.
- `derived/rsa-rsa-sample-1-sec.asc`,
  `derived/ed25519-cv25519-sample-1-sec.asc`: the secret parts of these
  sample keys exist only as gpg-agent key files in `privkeys/`. These are
  `gpg --export-secret-keys` (gpg 2.4.7) of the public key plus those
  files, unprotected as in GnuPG.
- `derived/msg_opaque_signed_256-tail-fixed.asc`: `ecc.scm` ends
  `ecc/msg_opaque_signed_256.asc` in `-----END PGP MESSAGE----` (four
  dashes); this copy has the fifth.

One file comes from elsewhere in `tests/vectors`: the rows for a message
with only the RFC 9580 A.3 certificate use `../rfc9580/a3-v6-cert.asc`.


## How the manifest's expectations were chosen

Each is the result GnuPG's own test script expects, changed only where
RFC 9580 or gfpipe's documented policy says otherwise (DSA signatures are
not good; no ElGamal; SED refused; v5 keys unsupported). Output hashes
are of the literal data as gpg 2.4.7 decrypts or verifies it; all those
literals are binary mode.

- `ecc.scm` (rows `ecc-*`): the P-256, P-384 and P-521 sample keys
  package. The 256 opaque-signed message verifies good, by the primary
  key, to `This is one line\n`. Each encrypted message decrypts with the
  secret key and passphrase `ecc` to the same line. The 384 and 521
  signatures are v3 signatures made by PGP Command Line 10; RFC 9580
  5.2.3.2 says a v3 signature MUST NOT be used with ECDSA, so they are
  expected not good, although gpg verifies them. The original 256 message
  ends its armor with a four-dash tail line, which RFC 9580 6.2 does not
  allow (five dashes): it is expected not good, although gpg reads it;
  `-tail-fixed` tests the signature alone. With only the public key the
  256 message does not decrypt.
- `decrypt.scm`, `decrypt-dsa.scm`, `signencrypt.scm` (rows `plain-*`,
  `bug537`): GnuPG decrypts these. They are encrypted to ElGamal subkeys
  (one@example.com in `secring.asc`, passphrase `def` from `defs.scm`;
  the PGP 5 key for `plain-1-pgp`), and `plain-*` use SED packets: none
  may decrypt in gfpipe, and the default action must leave no output file.
  The recipient is in `secring.asc`, not in `secdemo.asc` (which holds the
  Alpha to Zulu demo keys); both rings package.
- `verify-multifile.scm`, `decrypt-unwrap-verify.scm` and the samplemsgs
  (rows `clearsig-*`, `signed*`, `sig-*`, `enc*`): every signed message
  verifies good by exactly the signers gpg names (steve.biko, RSA-2048,
  and patrice.lumumba, Ed25519, both SHA-256). Every encrypted message
  decrypts, hidden recipients (key ID 0, RFC 9580 5.1) included, and the
  signed ones verify good too. With one signer's key missing, one
  signature is good and the exit code is not 0; with no signer's key the
  result is "no key"; with only public keys nothing decrypts.
- `import-revocation-certificate.scm` (rows `alpha-revoked*`): the
  revoked key packages; Alpha's signature (`signed-messages/msg_ols_asc`,
  DSA with SHA-1) is not good (gpg says REVKEYSIG).
- `key-selection.scm`: the five keys package, alone and together. Which
  one `--locate-key` picks at 2004-01-01 cannot be expressed here.
- `import.scm`, `issue2346.scm`, `issue5120.scm`, `samplekeys/README`: keys
  gpg imports package. These are `dda252ebb8ebe1af-*` (two keys with one
  long key ID, also together); `issue5120-key-0` (an Ed25519 secret whose
  MPI keeps its leading zero bytes, with a checksum over the octets as
  stored, RFC 9580 5.5.3); `bug894`; `bug1223-good`; `issue2346`;
  `silent-running`; `whats-new-in-2.1`; and the auth-only, E2E, EdDSA and
  zero-creation-time keys.
- `samplekeys/v5-sample-1-{pub,sec}.asc` (rows `v5-sample-1-*`): v5 keys,
  which gfpipe does not support: gfpack-make must refuse them.


## Left out

- `samplekeys/ecc-sample-{2,3}-sec.asc` as they are: they have no
  self-signatures at all, gpg needs `--allow-non-selfsigned-uid`, so there
  is no clear expected result. The merged copies in `derived/` are used
  instead.
- `samplekeys/pgp-desktop-skr.asc` with `E657FB60….asc`: a secret keyblock
  without signatures followed by the public keyblock of the same key. The
  runner keeps one block per primary key (the secret one) and cannot merge
  them as gpg does.
- `samplekeys/pqc-sample-*.key.asc`, `samplemsgs/pqc-sample-*.enc.asc`:
  GnuPG's pre-standard Kyber composite (algorithm 8, v5 subkeys, OCB
  packet). The secret keys exist only as gpg-agent files of an algorithm
  gpg 2.4 cannot export, so there is no clear expected result beyond "not
  decrypted".
- `samplekeys/ssh-*.key` (not OpenPGP) and `samplemsgs/mail-test-*.eml`
  (MIME).
- `4gb-packet.asc`: `4gb-packet.scm` runs only `--list-packets`, which the
  runner has no operation for.
- `bug1223-bogus.asc` (`import.scm` does not check its import),
  `pgp263-test.*` (PGP 2 v3 keys no test uses), `pubring.asc`,
  `privkeys/`, `tofu/`, `trust-pgp/` (trust models and agent files).
- The signing, encryption and `--locate-key` tests of these scripts: the
  runner only reads messages and packages keys.
